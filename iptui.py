#!/usr/bin/env python3
# iptui — IPTABLES Rule Manager — curses TUI
# Requires: python3 (curses), iptables, root privileges

import curses
import os
import shlex
import shutil
import subprocess
import sys

TABLES = ["filter", "nat", "mangle", "raw", "security"]

TABLE_DESCRIPTIONS = {
    "filter": "Default table — packet filtering (INPUT / OUTPUT / FORWARD)",
    "nat": "Network address translation (PRE/POSTROUTING, ...)",
    "mangle": "Packet alteration — TOS, TTL, marks, ...",
    "raw": "Pre-conntrack packet marking (NOTRACK, ...)",
    "security": "Mandatory access control (SELinux) marking",
}

# ── 256-color palette ─────────────────────────────────────
COL_HEADER_BG = 235
COL_HEADER_FG = 87
COL_SELECTED_BG = 23
COL_SELECTED_FG = 231
COL_BORDER = 240
COL_DIM = 242
COL_LABEL = 109
COL_VALUE = 253
COL_DANGER = 203
COL_SUCCESS = 78
COL_WARNING = 214

PAIR_HEADER = 1
PAIR_SELECTED = 2
PAIR_LABEL = 3
PAIR_VALUE = 4
PAIR_BORDER = 5
PAIR_DIM = 6
PAIR_DANGER = 7
PAIR_SUCCESS = 8
PAIR_WARNING = 9

FORM_FIELDS = [
    ("proto", "Protocol"),
    ("src", "Source"),
    ("dst", "Destination"),
    ("in_if", "In interface"),
    ("out_if", "Out interface"),
    ("sport", "Source port"),
    ("dport", "Dest port"),
    ("extra", "Extra match args"),
    ("jump", "Jump/Target"),
    ("target_opts", "Target options"),
    ("comment", "Comment"),
]


# ── iptables backend ───────────────────────────────────────

class IptablesError(Exception):
    pass


class Rule:
    def __init__(self, line_no, pkts, byts, tokens):
        self.line_no = line_no
        self.pkts = pkts
        self.bytes = byts
        self.tokens = tokens

    def spec_str(self):
        return shlex.join(self.tokens)


class Chain:
    def __init__(self, name, policy, rule_count):
        self.name = name
        self.policy = policy  # None for user-defined chains
        self.rule_count = rule_count

    @property
    def is_builtin(self):
        return self.policy is not None


class IptablesBackend:
    def __init__(self, binary="iptables"):
        self.binary = binary

    def run(self, args):
        proc = subprocess.run([self.binary, *args], capture_output=True, text=True)
        return proc.returncode, proc.stdout, proc.stderr

    def run_checked(self, args):
        rc, out, err = self.run(args)
        if rc != 0:
            raise IptablesError(err.strip() or f"{self.binary} {' '.join(args)} failed (rc={rc})")
        return out

    def get_chains(self, table):
        out = self.run_checked(["-t", table, "-S"])
        order = []
        counts = {}
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            tokens = shlex.split(line)
            if tokens[0] == "-P":
                order.append((tokens[1], tokens[2]))
            elif tokens[0] == "-N":
                order.append((tokens[1], None))
            elif tokens[0] == "-A":
                counts[tokens[1]] = counts.get(tokens[1], 0) + 1
        return [Chain(name, policy, counts.get(name, 0)) for name, policy in order]

    def get_rules(self, table, chain):
        out = self.run_checked(["-t", table, "-S", chain])
        rule_specs = []
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            tokens = shlex.split(line)
            if tokens[0] == "-A":
                rule_specs.append(tokens[2:])

        counters = {}
        rc, out, _err = self.run(["-t", table, "-L", chain, "-n", "-v", "--line-numbers"])
        if rc == 0:
            lines = out.splitlines()
            for line in lines[2:]:
                line = line.strip()
                if not line:
                    continue
                parts = line.split(None, 3)
                if len(parts) < 3:
                    continue
                try:
                    num = int(parts[0])
                except ValueError:
                    continue
                counters[num] = (parts[1], parts[2])

        rules = []
        for i, tokens in enumerate(rule_specs, start=1):
            pkts, byts = counters.get(i, ("0", "0"))
            rules.append(Rule(i, pkts, byts, tokens))
        return rules

    def add_rule(self, table, chain, tokens, position=None):
        if position is None:
            self.run_checked(["-t", table, "-A", chain, *tokens])
        else:
            self.run_checked(["-t", table, "-I", chain, str(position), *tokens])

    def replace_rule(self, table, chain, line_no, tokens):
        self.run_checked(["-t", table, "-R", chain, str(line_no), *tokens])

    def delete_rule(self, table, chain, line_no):
        self.run_checked(["-t", table, "-D", chain, str(line_no)])

    def move_rule(self, table, chain, from_line, to_line):
        if from_line == to_line:
            return
        rules = self.get_rules(table, chain)
        rule = next((r for r in rules if r.line_no == from_line), None)
        if rule is None:
            return
        self.delete_rule(table, chain, from_line)
        self.add_rule(table, chain, rule.tokens, position=to_line)

    def new_chain(self, table, name):
        self.run_checked(["-t", table, "-N", name])

    def delete_chain(self, table, name):
        self.run_checked(["-t", table, "-X", name])

    def rename_chain(self, table, old, new):
        self.run_checked(["-t", table, "-E", old, new])

    def flush_chain(self, table, chain):
        self.run_checked(["-t", table, "-F", chain])

    def set_policy(self, table, chain, policy):
        self.run_checked(["-t", table, "-P", chain, policy])

    def zero_counters(self, table, chain):
        self.run_checked(["-t", table, "-Z", chain])


# ── rule spec <-> form fields ──────────────────────────────

SIMPLE_FLAGS = {
    "-p": "proto", "--protocol": "proto",
    "-s": "src", "--source": "src",
    "-d": "dst", "--destination": "dst",
    "-i": "in_if", "--in-interface": "in_if",
    "-o": "out_if", "--out-interface": "out_if",
}


def empty_fields():
    return {key: "" for key, _ in FORM_FIELDS}


def parse_rule_spec(tokens):
    fields = empty_fields()
    remaining = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in SIMPLE_FLAGS and i + 1 < len(tokens):
            fields[SIMPLE_FLAGS[tok]] = tokens[i + 1]
            i += 2
            continue
        if tok in ("--sport", "--source-port") and i + 1 < len(tokens):
            fields["sport"] = tokens[i + 1]
            i += 2
            continue
        if tok in ("--dport", "--destination-port") and i + 1 < len(tokens):
            fields["dport"] = tokens[i + 1]
            i += 2
            continue
        if tok == "-m" and i + 3 < len(tokens) and tokens[i + 1] == "comment" and tokens[i + 2] == "--comment":
            fields["comment"] = tokens[i + 3]
            i += 4
            continue
        remaining.append(tok)
        i += 1

    jump_idx = None
    for idx, tok in enumerate(remaining):
        if tok in ("-j", "-g", "--jump"):
            jump_idx = idx
            break

    if jump_idx is not None and jump_idx + 1 < len(remaining):
        fields["jump"] = remaining[jump_idx + 1]
        fields["extra"] = shlex.join(remaining[:jump_idx])
        fields["target_opts"] = shlex.join(remaining[jump_idx + 2:])
    else:
        fields["extra"] = shlex.join(remaining)

    return fields


def build_rule_spec(fields):
    tokens = []
    if fields.get("proto"):
        tokens += ["-p", fields["proto"]]
    if fields.get("src"):
        tokens += ["-s", fields["src"]]
    if fields.get("dst"):
        tokens += ["-d", fields["dst"]]
    if fields.get("in_if"):
        tokens += ["-i", fields["in_if"]]
    if fields.get("out_if"):
        tokens += ["-o", fields["out_if"]]
    if fields.get("sport"):
        tokens += ["--sport", fields["sport"]]
    if fields.get("dport"):
        tokens += ["--dport", fields["dport"]]
    if fields.get("extra"):
        tokens += shlex.split(fields["extra"])
    if fields.get("jump"):
        tokens += ["-j", fields["jump"]]
        if fields.get("target_opts"):
            tokens += shlex.split(fields["target_opts"])
    if fields.get("comment"):
        tokens += ["-m", "comment", "--comment", fields["comment"]]
    return tokens


def summarize_rule(tokens):
    f = parse_rule_spec(tokens)
    src = f["src"] or "anywhere"
    dst = f["dst"] or "anywhere"
    if f["sport"]:
        src += f":{f['sport']}"
    if f["dport"]:
        dst += f":{f['dport']}"
    parts = [f["proto"] or "all", f"{src} -> {dst}"]
    if f["in_if"]:
        parts.append(f"in={f['in_if']}")
    if f["out_if"]:
        parts.append(f"out={f['out_if']}")
    parts.append(f"-j {f['jump'] or '-'}")
    if f["comment"]:
        parts.append(f"# {f['comment']}")
    return "  ".join(parts)


# ── small curses helpers ───────────────────────────────────

def addstr(win, y, x, text, attr=0):
    try:
        win.addstr(y, x, text, attr)
    except curses.error:
        pass


def policy_attr(policy):
    if policy in ("ACCEPT", "RETURN"):
        return curses.color_pair(PAIR_SUCCESS)
    if policy in ("DROP", "REJECT"):
        return curses.color_pair(PAIR_DANGER)
    return curses.color_pair(PAIR_VALUE)


class LineEditor:
    def __init__(self, text=""):
        self.text = text
        self.cursor = len(text)

    def handle_key(self, ch):
        if ch == curses.KEY_LEFT:
            self.cursor = max(0, self.cursor - 1)
        elif ch == curses.KEY_RIGHT:
            self.cursor = min(len(self.text), self.cursor + 1)
        elif ch in (curses.KEY_HOME, 1):
            self.cursor = 0
        elif ch in (curses.KEY_END, 5):
            self.cursor = len(self.text)
        elif ch in (curses.KEY_BACKSPACE, 127, 8):
            if self.cursor > 0:
                self.text = self.text[:self.cursor - 1] + self.text[self.cursor:]
                self.cursor -= 1
        elif ch == curses.KEY_DC:
            if self.cursor < len(self.text):
                self.text = self.text[:self.cursor] + self.text[self.cursor + 1:]
        elif 32 <= ch <= 126:
            self.text = self.text[:self.cursor] + chr(ch) + self.text[self.cursor:]
            self.cursor += 1


# ── application ─────────────────────────────────────────────

class App:
    def __init__(self):
        self.backend = IptablesBackend()
        self.screen = "TABLES"
        self.quit = False

        self.table_idx = 0
        self.table = None

        self.chains = []
        self.chain_idx = 0
        self.chain = None

        self.rules = []
        self.rule_idx = 0

    # -- data loading -------------------------------------------------

    def load_chains(self, stdscr):
        try:
            self.chains = self.backend.get_chains(self.table)
            if self.chain_idx >= len(self.chains):
                self.chain_idx = max(0, len(self.chains) - 1)
            return True
        except IptablesError as e:
            self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
            return False

    def load_rules(self, stdscr):
        try:
            self.rules = self.backend.get_rules(self.table, self.chain)
            if self.rule_idx >= len(self.rules):
                self.rule_idx = max(0, len(self.rules) - 1)
            return True
        except IptablesError as e:
            self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
            return False

    # -- generic drawing -----------------------------------------------

    def init_colors(self):
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(PAIR_HEADER, COL_HEADER_FG, COL_HEADER_BG)
        curses.init_pair(PAIR_SELECTED, COL_SELECTED_FG, COL_SELECTED_BG)
        curses.init_pair(PAIR_LABEL, COL_LABEL, -1)
        curses.init_pair(PAIR_VALUE, COL_VALUE, -1)
        curses.init_pair(PAIR_BORDER, COL_BORDER, -1)
        curses.init_pair(PAIR_DIM, COL_DIM, -1)
        curses.init_pair(PAIR_DANGER, COL_DANGER, -1)
        curses.init_pair(PAIR_SUCCESS, COL_SUCCESS, -1)
        curses.init_pair(PAIR_WARNING, COL_WARNING, -1)

    def draw_header(self, stdscr, title):
        h, w = stdscr.getmaxyx()
        addstr(stdscr, 0, 0, " " * (w - 1), curses.color_pair(PAIR_HEADER))
        addstr(stdscr, 0, 2, title[:w - 4], curses.color_pair(PAIR_HEADER))

    def draw_footer(self, stdscr, hints):
        h, w = stdscr.getmaxyx()
        addstr(stdscr, h - 1, 0, hints[:w - 1], curses.color_pair(PAIR_DIM))

    def draw_list(self, stdscr, items, selected_idx, start_y=2):
        h, w = stdscr.getmaxyx()
        visible = max(1, h - start_y - 1)
        if len(items) <= visible:
            scroll = 0
        else:
            scroll = max(0, min(selected_idx - visible // 2, len(items) - visible))
        for row, idx in enumerate(range(scroll, min(len(items), scroll + visible))):
            y = start_y + row
            marker = "› " if idx == selected_idx else "  "
            attr = curses.color_pair(PAIR_SELECTED) if idx == selected_idx else curses.color_pair(PAIR_VALUE)
            line = (marker + items[idx])[:w - 1]
            addstr(stdscr, y, 0, line.ljust(w - 1), attr)

    # -- modals -----------------------------------------------------------

    def show_message(self, stdscr, title, message, color=PAIR_VALUE):
        h, w = stdscr.getmaxyx()
        lines = []
        for raw in message.splitlines() or [""]:
            while len(raw) > w - 6:
                lines.append(raw[:w - 6])
                raw = raw[w - 6:]
            lines.append(raw)
        box_w = min(max(len(title) + 4, max((len(l) for l in lines), default=0) + 4, 30), w - 2)
        box_h = min(len(lines) + 4, h - 2)
        y0 = max(0, (h - box_h) // 2)
        x0 = max(0, (w - box_w) // 2)
        win = stdscr.derwin(box_h, box_w, y0, x0)
        win.erase()
        win.attron(curses.color_pair(PAIR_BORDER))
        win.box()
        win.attroff(curses.color_pair(PAIR_BORDER))
        addstr(win, 0, 2, f" {title} ", curses.color_pair(color))
        for i, line in enumerate(lines[:box_h - 4]):
            addstr(win, 1 + i, 2, line, curses.color_pair(PAIR_VALUE))
        addstr(win, box_h - 2, 2, "Press any key to continue", curses.color_pair(PAIR_DIM))
        win.refresh()
        win.getch()

    def confirm(self, stdscr, message, danger=True):
        h, w = stdscr.getmaxyx()
        box_w = min(max(len(message) + 4, 30), w - 2)
        box_h = 5
        y0 = max(0, (h - box_h) // 2)
        x0 = max(0, (w - box_w) // 2)
        win = stdscr.derwin(box_h, box_w, y0, x0)
        win.erase()
        color = PAIR_DANGER if danger else PAIR_WARNING
        win.attron(curses.color_pair(color))
        win.box()
        win.attroff(curses.color_pair(color))
        addstr(win, 1, 2, message[:box_w - 4], curses.color_pair(PAIR_VALUE))
        addstr(win, 3, 2, "[y] Yes   [n / Esc] No", curses.color_pair(PAIR_DIM))
        win.refresh()
        while True:
            ch = win.getch()
            if ch in (ord('y'), ord('Y')):
                return True
            if ch in (ord('n'), ord('N'), 27):
                return False

    def prompt_text(self, stdscr, title, initial=""):
        h, w = stdscr.getmaxyx()
        box_w = min(max(len(title) + 4, 50), w - 2)
        box_h = 4
        y0 = max(0, (h - box_h) // 2)
        x0 = max(0, (w - box_w) // 2)
        win = stdscr.derwin(box_h, box_w, y0, x0)
        editor = LineEditor(initial)
        curses.curs_set(1)
        try:
            while True:
                win.erase()
                win.attron(curses.color_pair(PAIR_BORDER))
                win.box()
                win.attroff(curses.color_pair(PAIR_BORDER))
                addstr(win, 0, 2, f" {title} ", curses.color_pair(PAIR_HEADER))
                field_w = box_w - 4
                text, cursor = editor.text, editor.cursor
                if len(text) < field_w:
                    disp, cx = text, cursor
                else:
                    start = max(0, cursor - field_w + 1)
                    disp, cx = text[start:start + field_w], cursor - start
                addstr(win, 1, 2, disp.ljust(field_w), curses.color_pair(PAIR_VALUE))
                addstr(win, 2, 2, "Enter: ok   Esc: cancel", curses.color_pair(PAIR_DIM))
                win.move(1, 2 + cx)
                win.refresh()
                ch = win.getch()
                if ch in (curses.KEY_ENTER, 10, 13):
                    return editor.text.strip()
                if ch == 27:
                    return None
                editor.handle_key(ch)
        finally:
            curses.curs_set(0)

    def select_from_list(self, stdscr, title, options):
        idx = 0
        h, w = stdscr.getmaxyx()
        box_w = min(max(len(title) + 4, max(len(o) for o in options) + 6), w - 2)
        box_h = len(options) + 4
        y0 = max(0, (h - box_h) // 2)
        x0 = max(0, (w - box_w) // 2)
        win = stdscr.derwin(box_h, box_w, y0, x0)
        while True:
            win.erase()
            win.attron(curses.color_pair(PAIR_BORDER))
            win.box()
            win.attroff(curses.color_pair(PAIR_BORDER))
            addstr(win, 0, 2, f" {title} ", curses.color_pair(PAIR_HEADER))
            for i, opt in enumerate(options):
                attr = curses.color_pair(PAIR_SELECTED) if i == idx else curses.color_pair(PAIR_VALUE)
                addstr(win, 2 + i, 2, opt.ljust(box_w - 4), attr)
            addstr(win, box_h - 1, 2, "Enter: select   Esc: cancel", curses.color_pair(PAIR_DIM))
            win.refresh()
            ch = win.getch()
            if ch in (curses.KEY_UP, ord('k')):
                idx = (idx - 1) % len(options)
            elif ch in (curses.KEY_DOWN, ord('j')):
                idx = (idx + 1) % len(options)
            elif ch in (curses.KEY_ENTER, 10, 13):
                return options[idx]
            elif ch == 27:
                return None

    def rule_form(self, stdscr, title, initial):
        editors = {key: LineEditor(initial.get(key, "")) for key, _ in FORM_FIELDS}
        focus = 0
        curses.curs_set(1)
        try:
            while True:
                h, w = stdscr.getmaxyx()
                box_w = min(74, w - 2)
                box_h = min(len(FORM_FIELDS) + 5, h - 2)
                y0 = max(0, (h - box_h) // 2)
                x0 = max(0, (w - box_w) // 2)
                win = stdscr.derwin(box_h, box_w, y0, x0)
                win.erase()
                win.attron(curses.color_pair(PAIR_BORDER))
                win.box()
                win.attroff(curses.color_pair(PAIR_BORDER))
                addstr(win, 0, 2, f" {title} ", curses.color_pair(PAIR_HEADER))

                label_w = 18
                field_w = box_w - label_w - 4
                cur_y = cur_x = None
                for i, (key, label) in enumerate(FORM_FIELDS):
                    y = 1 + i
                    label_attr = curses.color_pair(PAIR_SELECTED if i == focus else PAIR_LABEL)
                    addstr(win, y, 2, f"{label:<{label_w}}", label_attr)
                    ed = editors[key]
                    if len(ed.text) < field_w:
                        disp, cx = ed.text, ed.cursor
                    else:
                        start = max(0, ed.cursor - field_w + 1)
                        disp, cx = ed.text[start:start + field_w], ed.cursor - start
                    addstr(win, y, 2 + label_w, disp.ljust(field_w), curses.color_pair(PAIR_VALUE))
                    if i == focus:
                        cur_y, cur_x = y, 2 + label_w + cx

                preview = shlex.join(build_rule_spec({k: e.text.strip() for k, e in editors.items()}))
                addstr(win, box_h - 3, 2, "Preview:", curses.color_pair(PAIR_DIM))
                addstr(win, box_h - 2, 2, preview[:box_w - 4], curses.color_pair(PAIR_VALUE))

                if cur_y is not None:
                    win.move(cur_y, cur_x)
                win.refresh()

                ch = win.getch()
                if ch == 27:
                    return None
                if ch in (curses.KEY_ENTER, 10, 13):
                    return {k: e.text.strip() for k, e in editors.items()}
                if ch in (9, curses.KEY_DOWN):
                    focus = (focus + 1) % len(FORM_FIELDS)
                elif ch in (curses.KEY_BTAB, curses.KEY_UP):
                    focus = (focus - 1) % len(FORM_FIELDS)
                else:
                    editors[FORM_FIELDS[focus][0]].handle_key(ch)
        finally:
            curses.curs_set(0)

    # -- screen: TABLES -----------------------------------------------

    def screen_tables(self, stdscr):
        stdscr.erase()
        self.draw_header(stdscr, "iptui — IPTABLES Rule Manager")
        items = []
        for t in TABLES:
            items.append(f"{t:<10}  {TABLE_DESCRIPTIONS.get(t, '')}")
        self.draw_list(stdscr, items, self.table_idx)
        self.draw_footer(stdscr, "↑/↓ select   Enter: open table   q: quit")
        stdscr.refresh()

        ch = stdscr.getch()
        if ch in (curses.KEY_UP, ord('k')):
            self.table_idx = (self.table_idx - 1) % len(TABLES)
        elif ch in (curses.KEY_DOWN, ord('j')):
            self.table_idx = (self.table_idx + 1) % len(TABLES)
        elif ch in (curses.KEY_ENTER, 10, 13):
            self.table = TABLES[self.table_idx]
            self.chain_idx = 0
            if self.load_chains(stdscr):
                self.screen = "CHAINS"
        elif ch in (ord('q'), ord('Q'), 27):
            self.quit = True

    # -- screen: CHAINS ------------------------------------------------

    def screen_chains(self, stdscr):
        stdscr.erase()
        self.draw_header(stdscr, f"iptui — table: {self.table}")
        items = []
        for c in self.chains:
            policy = c.policy if c.policy else "-"
            items.append(f"{c.name:<20} policy={policy:<8} {c.rule_count} rule(s)")
        if not items:
            items = ["(no chains)"]
        self.draw_list(stdscr, items, self.chain_idx)
        self.draw_footer(
            stdscr,
            "Enter: rules  n: new chain  d: delete  r: rename  "
            "p: policy  f: flush  z: zero  Esc: back  q: quit",
        )
        stdscr.refresh()

        ch = stdscr.getch()
        if ch in (curses.KEY_UP, ord('k')):
            if self.chains:
                self.chain_idx = (self.chain_idx - 1) % len(self.chains)
        elif ch in (curses.KEY_DOWN, ord('j')):
            if self.chains:
                self.chain_idx = (self.chain_idx + 1) % len(self.chains)
        elif ch in (curses.KEY_ENTER, 10, 13):
            if self.chains:
                self.chain = self.chains[self.chain_idx].name
                self.rule_idx = 0
                if self.load_rules(stdscr):
                    self.screen = "RULES"
        elif ch == ord('n'):
            name = self.prompt_text(stdscr, "New chain name")
            if name:
                try:
                    self.backend.new_chain(self.table, name)
                    self.load_chains(stdscr)
                except IptablesError as e:
                    self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch == ord('d'):
            if self.chains:
                c = self.chains[self.chain_idx]
                if c.is_builtin:
                    self.show_message(stdscr, "Error", "Cannot delete a built-in chain.", PAIR_DANGER)
                elif self.confirm(stdscr, f"Delete chain '{c.name}'?"):
                    try:
                        self.backend.delete_chain(self.table, c.name)
                        self.load_chains(stdscr)
                    except IptablesError as e:
                        self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch == ord('r'):
            if self.chains:
                c = self.chains[self.chain_idx]
                if c.is_builtin:
                    self.show_message(stdscr, "Error", "Cannot rename a built-in chain.", PAIR_DANGER)
                else:
                    new_name = self.prompt_text(stdscr, f"Rename '{c.name}' to", c.name)
                    if new_name and new_name != c.name:
                        try:
                            self.backend.rename_chain(self.table, c.name, new_name)
                            self.load_chains(stdscr)
                        except IptablesError as e:
                            self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch == ord('p'):
            if self.chains:
                c = self.chains[self.chain_idx]
                if not c.is_builtin:
                    self.show_message(stdscr, "Error", "Only built-in chains have a policy.", PAIR_DANGER)
                else:
                    policy = self.select_from_list(stdscr, f"Policy for {c.name}", ["ACCEPT", "DROP"])
                    if policy and policy != c.policy:
                        try:
                            self.backend.set_policy(self.table, c.name, policy)
                            self.load_chains(stdscr)
                        except IptablesError as e:
                            self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch == ord('f'):
            if self.chains:
                c = self.chains[self.chain_idx]
                if self.confirm(stdscr, f"Flush all rules in '{c.name}'?"):
                    try:
                        self.backend.flush_chain(self.table, c.name)
                        self.load_chains(stdscr)
                    except IptablesError as e:
                        self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch == ord('z'):
            if self.chains:
                c = self.chains[self.chain_idx]
                try:
                    self.backend.zero_counters(self.table, c.name)
                except IptablesError as e:
                    self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch in (ord('q'), ord('Q')):
            self.quit = True
        elif ch == 27:
            self.screen = "TABLES"

    # -- screen: RULES --------------------------------------------------

    def screen_rules(self, stdscr):
        stdscr.erase()
        chain = self.chains[self.chain_idx] if self.chain_idx < len(self.chains) else None
        policy = chain.policy if chain and chain.is_builtin else None
        title = f"iptui — {self.table} / {self.chain}"
        if policy:
            title += f"  (policy: {policy})"
        self.draw_header(stdscr, title)
        items = []
        for r in self.rules:
            items.append(f"{r.line_no:>3}  {r.pkts:>6} pkts {r.bytes:>8} bytes  {summarize_rule(r.tokens)}")
        if not items:
            items = ["(no rules)"]
        self.draw_list(stdscr, items, self.rule_idx)
        self.draw_footer(
            stdscr,
            "a: append  i: insert  Enter/e: edit  d: delete  "
            "K/J: move up/down  z: zero  Esc: back  q: quit",
        )
        stdscr.refresh()

        ch = stdscr.getch()
        n = len(self.rules)
        if ch in (curses.KEY_UP, ord('k')):
            if n:
                self.rule_idx = (self.rule_idx - 1) % n
        elif ch in (curses.KEY_DOWN, ord('j')):
            if n:
                self.rule_idx = (self.rule_idx + 1) % n
        elif ch == ord('a'):
            self._add_rule(stdscr, position=None)
        elif ch == ord('i'):
            position = self.rules[self.rule_idx].line_no if n else None
            self._add_rule(stdscr, position=position)
        elif ch in (curses.KEY_ENTER, 10, 13, ord('e')):
            if n:
                self._edit_rule(stdscr)
        elif ch == ord('d'):
            if n:
                r = self.rules[self.rule_idx]
                if self.confirm(stdscr, f"Delete rule #{r.line_no} ({r.tokens[-1] if r.tokens else ''})?"):
                    try:
                        self.backend.delete_rule(self.table, self.chain, r.line_no)
                        self.load_rules(stdscr)
                        self.load_chains(stdscr)
                    except IptablesError as e:
                        self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch == ord('K'):
            if n and self.rule_idx > 0:
                r = self.rules[self.rule_idx]
                try:
                    self.backend.move_rule(self.table, self.chain, r.line_no, r.line_no - 1)
                    self.load_rules(stdscr)
                    self.rule_idx -= 1
                except IptablesError as e:
                    self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch == ord('J'):
            if n and self.rule_idx < n - 1:
                r = self.rules[self.rule_idx]
                try:
                    self.backend.move_rule(self.table, self.chain, r.line_no, r.line_no + 1)
                    self.load_rules(stdscr)
                    self.rule_idx += 1
                except IptablesError as e:
                    self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch == ord('z'):
            try:
                self.backend.zero_counters(self.table, self.chain)
                self.load_rules(stdscr)
            except IptablesError as e:
                self.show_message(stdscr, "Error", str(e), PAIR_DANGER)
        elif ch in (ord('q'), ord('Q')):
            self.quit = True
        elif ch == 27:
            self.screen = "CHAINS"

    def _add_rule(self, stdscr, position):
        title = f"New rule — {self.table}/{self.chain}"
        fields = self.rule_form(stdscr, title, empty_fields())
        if fields is None:
            return
        tokens = build_rule_spec(fields)
        if not tokens:
            return
        try:
            self.backend.add_rule(self.table, self.chain, tokens, position=position)
            self.load_rules(stdscr)
            self.load_chains(stdscr)
            if position is not None:
                self.rule_idx = max(0, position - 1)
            else:
                self.rule_idx = max(0, len(self.rules) - 1)
        except IptablesError as e:
            self.show_message(stdscr, "Error", str(e), PAIR_DANGER)

    def _edit_rule(self, stdscr):
        r = self.rules[self.rule_idx]
        title = f"Edit rule #{r.line_no} — {self.table}/{self.chain}"
        initial = parse_rule_spec(r.tokens)
        fields = self.rule_form(stdscr, title, initial)
        if fields is None:
            return
        tokens = build_rule_spec(fields)
        if not tokens:
            return
        try:
            self.backend.replace_rule(self.table, self.chain, r.line_no, tokens)
            self.load_rules(stdscr)
        except IptablesError as e:
            self.show_message(stdscr, "Error", str(e), PAIR_DANGER)

    # -- main loop -------------------------------------------------------

    def run(self, stdscr):
        self.init_colors()
        curses.curs_set(0)
        while not self.quit:
            if self.screen == "TABLES":
                self.screen_tables(stdscr)
            elif self.screen == "CHAINS":
                self.screen_chains(stdscr)
            elif self.screen == "RULES":
                self.screen_rules(stdscr)


def main():
    if os.geteuid() != 0:
        sys.stderr.write("iptui: must be run as root (try: sudo ./iptui.py)\n")
        sys.exit(1)
    if shutil.which("iptables") is None:
        sys.stderr.write("iptui: 'iptables' binary not found in PATH\n")
        sys.exit(1)

    app = App()
    curses.wrapper(app.run)


if __name__ == "__main__":
    main()
