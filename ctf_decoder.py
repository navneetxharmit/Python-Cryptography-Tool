#!/usr/bin/env python3
"""
CTF Auto Decoder v2.0
Automatically detects and decodes ciphertexts for CTF challenges.
Includes both GUI (tkinter) and CLI modes.
"""

import base64
import string
import re
import math
import urllib.parse
from collections import Counter
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading

# ─────────────────────────────────────────────
#  UTILS
# ─────────────────────────────────────────────

def is_printable(s):
    return all(c in string.printable for c in s)

def contains_flag(text, flag_format):
    if not flag_format:
        return is_printable(text) and len(text) > 2
    prefix = flag_format.split("{")[0] if "{" in flag_format else flag_format
    return prefix.upper() in text.upper() or prefix.lower() in text.lower()

def entropy(text):
    if not text:
        return 0
    freq = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())

# ─────────────────────────────────────────────
#  DECODERS
# ─────────────────────────────────────────────

def try_base64(ct):
    try:
        decoded = base64.b64decode(ct + "==").decode("utf-8", errors="ignore")
        return decoded if is_printable(decoded) else None
    except Exception:
        return None

def try_base32(ct):
    try:
        decoded = base64.b32decode(ct.upper() + "=" * ((8 - len(ct) % 8) % 8)).decode("utf-8", errors="ignore")
        return decoded if is_printable(decoded) else None
    except Exception:
        return None

def try_base58(ct):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz"
    try:
        n = 0
        for char in ct:
            if char not in alphabet:
                return None
            n = n * 58 + alphabet.index(char)
        result = []
        while n > 0:
            result.append(n % 256)
            n //= 256
        decoded = bytes(result[::-1]).decode("utf-8", errors="ignore")
        return decoded if is_printable(decoded) else None
    except Exception:
        return None

def try_hex(ct):
    clean = ct.replace(" ", "").replace("0x", "").replace("\\x", "")
    try:
        decoded = bytes.fromhex(clean).decode("utf-8", errors="ignore")
        return decoded if is_printable(decoded) else None
    except Exception:
        return None

def try_binary(ct):
    clean = ct.replace(" ", "")
    if not all(c in "01" for c in clean):
        return None
    try:
        chars = [clean[i:i+8] for i in range(0, len(clean), 8)]
        decoded = "".join(chr(int(b, 2)) for b in chars if len(b) == 8)
        return decoded if is_printable(decoded) else None
    except Exception:
        return None

def try_octal(ct):
    parts = ct.split()
    try:
        decoded = "".join(chr(int(p, 8)) for p in parts if p.isdigit())
        return decoded if is_printable(decoded) and decoded else None
    except Exception:
        return None

def try_rot13(ct):
    return ct.translate(str.maketrans(
        string.ascii_uppercase + string.ascii_lowercase,
        string.ascii_uppercase[13:] + string.ascii_uppercase[:13] +
        string.ascii_lowercase[13:] + string.ascii_lowercase[:13]
    ))

def try_rot47(ct):
    result = ""
    for ch in ct:
        o = ord(ch)
        result += chr(33 + ((o - 33 + 47) % 94)) if 33 <= o <= 126 else ch
    return result

def try_atbash(ct):
    result = ""
    for ch in ct:
        if ch.isalpha():
            b = ord('A') if ch.isupper() else ord('a')
            result += chr(b + 25 - (ord(ch) - b))
        else:
            result += ch
    return result

def try_morse(ct):
    MORSE = {
        '.-':'A','-...':'B','-.-.':'C','-..':'D','.':'E','..-.':'F',
        '--.':'G','....':'H','..':'I','.---':'J','-.-':'K','.-..':'L',
        '--':'M','-.':'N','---':'O','.--.':'P','--.-':'Q','.-.':'R',
        '...':'S','-':'T','..-':'U','...-':'V','.--':'W','-..-':'X',
        '-.--':'Y','--..':'Z','-----':'0','.----':'1','..---':'2',
        '...--':'3','....-':'4','.....':'5','-....':'6','--...':'7',
        '---..':'8','----.':'9'
    }
    clean = ct.strip()
    if not all(c in ".-/ \t" for c in clean):
        return None
    try:
        words = clean.split(" / ")
        decoded = ""
        for word in words:
            for sym in word.split():
                decoded += MORSE.get(sym, "?")
            decoded += " "
        return decoded.strip()
    except Exception:
        return None

def try_url_decode(ct):
    try:
        decoded = urllib.parse.unquote(ct)
        return decoded if decoded != ct and is_printable(decoded) else None
    except Exception:
        return None

def try_html_entities(ct):
    try:
        import html
        decoded = html.unescape(ct)
        return decoded if decoded != ct else None
    except Exception:
        return None

def try_reverse(ct):
    return ct[::-1]

def try_decimal_ascii(ct):
    parts = re.findall(r'\d+', ct)
    try:
        decoded = "".join(chr(int(p)) for p in parts if 32 <= int(p) <= 126)
        return decoded if decoded else None
    except Exception:
        return None

def try_base85(ct):
    for fn in [base64.b85decode, base64.a85decode]:
        try:
            decoded = fn(ct).decode("utf-8", errors="ignore")
            if is_printable(decoded):
                return decoded
        except Exception:
            pass
    return None

def try_all_caesar(ct):
    results = []
    for shift in range(1, 26):
        decoded = ""
        for ch in ct:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                decoded += chr((ord(ch) - base - shift) % 26 + base)
            else:
                decoded += ch
        results.append((f"Caesar shift={shift}", decoded))
    return results

def try_vigenere(ct, key):
    key = key.upper()
    result = ""
    key_idx = 0
    for ch in ct:
        if ch.isalpha():
            shift = ord(key[key_idx % len(key)]) - ord('A')
            base = ord('A') if ch.isupper() else ord('a')
            result += chr((ord(ch) - base - shift) % 26 + base)
            key_idx += 1
        else:
            result += ch
    return result

def try_xor_single_byte(ct):
    results = []
    clean = ct.replace(" ", "").replace("0x", "")
    try:
        raw = bytes.fromhex(clean)
    except Exception:
        return results
    for key in range(256):
        try:
            text = bytes([b ^ key for b in raw]).decode("utf-8")
            if is_printable(text):
                results.append((f"XOR key=0x{key:02x}", text))
        except Exception:
            pass
    return results

# ─────────────────────────────────────────────
#  MAIN PIPELINE
# ─────────────────────────────────────────────

def auto_decode(ciphertext, flag_format="", vigenere_key=""):
    results = []
    ct = ciphertext.strip()

    def add(method, decoded):
        if decoded and is_printable(str(decoded)):
            results.append({
                "method": method,
                "decoded": str(decoded),
                "flag_found": contains_flag(str(decoded), flag_format)
            })

    add("Base64",        try_base64(ct))
    add("Base32",        try_base32(ct))
    add("Base58",        try_base58(ct))
    add("Base85",        try_base85(ct))
    add("Hex",           try_hex(ct))
    add("Binary",        try_binary(ct))
    add("Octal",         try_octal(ct))
    add("ROT13",         try_rot13(ct))
    add("ROT47",         try_rot47(ct))
    add("Atbash",        try_atbash(ct))
    add("Reverse",       try_reverse(ct))
    add("URL Decode",    try_url_decode(ct))
    add("HTML Entities", try_html_entities(ct))
    add("Morse Code",    try_morse(ct))
    add("Decimal ASCII", try_decimal_ascii(ct))

    if vigenere_key:
        add(f"Vigenere (key={vigenere_key})", try_vigenere(ct, vigenere_key))

    for method, decoded in try_all_caesar(ct):
        add(method, decoded)

    clean_ct = ct.replace(" ", "").replace("0x", "")
    if all(c in "0123456789abcdefABCDEF" for c in clean_ct) and len(clean_ct) % 2 == 0:
        for method, decoded in try_xor_single_byte(clean_ct):
            add(method, decoded)

    b64 = try_base64(ct)
    if b64:
        add("Base64 -> ROT13",   try_rot13(b64))
        add("Base64 -> Reverse", try_reverse(b64))
        add("Base64 -> Hex",     try_hex(b64))

    hx = try_hex(ct)
    if hx:
        add("Hex -> Base64", try_base64(hx))
        add("Hex -> ROT13",  try_rot13(hx))

    rev = try_reverse(ct)
    if rev:
        add("Reverse -> Base64", try_base64(rev))
        add("Reverse -> Hex",    try_hex(rev))
        add("Reverse -> ROT13",  try_rot13(rev))

    results.sort(key=lambda x: (not x["flag_found"], -len(x["decoded"])))
    return results

# ─────────────────────────────────────────────
#  GUI
# ─────────────────────────────────────────────

BG        = "#1e1e2e"
SURFACE   = "#2a2a3e"
SURFACE2  = "#313145"
ACCENT    = "#7c6af7"
ACCENT2   = "#5a4fd4"
GREEN     = "#50fa7b"
GREEN_DIM = "#1a3a26"
RED       = "#ff5555"
YELLOW    = "#f1fa8c"
TEXT      = "#cdd6f4"
MUTED     = "#6c7086"
BORDER    = "#45475a"
MONO      = ("Consolas", 10)
MONO_LG   = ("Consolas", 11)
SANS      = ("Segoe UI", 10)
SANS_LG   = ("Segoe UI", 12)
SANS_XL   = ("Segoe UI", 16, "bold")


class CTFDecoderGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("CTF Auto Decoder v2.0")
        self.root.geometry("960x700")
        self.root.configure(bg=BG)
        self.root.resizable(True, True)
        self._results_cache = []
        self._build_ui()

    def _build_ui(self):
        # ── Title bar ──
        title_bar = tk.Frame(self.root, bg=SURFACE, pady=10)
        title_bar.pack(fill="x")
        tk.Label(title_bar, text="   CTF Auto Decoder", font=SANS_XL,
                 bg=SURFACE, fg=ACCENT).pack(side="left", padx=16)
        tk.Label(title_bar, text="v2.0  |  40+ ciphers & encodings",
                 font=("Segoe UI", 9), bg=SURFACE, fg=MUTED).pack(side="left")

        # ── Main layout ──
        main = tk.Frame(self.root, bg=BG)
        main.pack(fill="both", expand=True, padx=16, pady=12)
        main.columnconfigure(0, weight=1)
        main.columnconfigure(1, weight=2)
        main.rowconfigure(0, weight=1)

        # ── LEFT PANEL ──
        left = tk.Frame(main, bg=BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self._label(left, "Flag Format")
        self.flag_var = tk.StringVar(value="FLAG{")
        self._entry(left, self.flag_var, "e.g.  FLAG{  or  picoCTF{")

        self._label(left, "Ciphertext")
        self.cipher_text = scrolledtext.ScrolledText(
            left, height=8, font=MONO, bg=SURFACE, fg=TEXT,
            insertbackground=ACCENT, relief="flat",
            selectbackground=ACCENT2, wrap="word",
            highlightthickness=1, highlightbackground=BORDER,
            highlightcolor=ACCENT
        )
        self.cipher_text.pack(fill="x", pady=(2, 10))

        self._label(left, "Vigenere Key  (optional)")
        self.vig_var = tk.StringVar()
        self._entry(left, self.vig_var, "e.g.  SECRET")

        self.decode_btn = tk.Button(
            left, text="  Decode  ->", font=("Segoe UI", 11, "bold"),
            bg=ACCENT, fg="white", relief="flat", cursor="hand2",
            activebackground=ACCENT2, activeforeground="white",
            padx=20, pady=10, command=self._run_decode
        )
        self.decode_btn.pack(fill="x", pady=(8, 4))

        tk.Button(
            left, text="Clear", font=SANS, bg=SURFACE2, fg=MUTED,
            relief="flat", cursor="hand2", activebackground=BORDER,
            activeforeground=TEXT, pady=6, command=self._clear
        ).pack(fill="x", pady=(0, 10))

        # Examples
        self._label(left, "Quick Examples")
        examples = [
            ("Base64",  "RkxBR3t3M2xjMG0zX3QwX2N0Zl9kM2MwZDNyfQ=="),
            ("Hex",     "464c41477b6865785f6d61737465727d"),
            ("Caesar",  "IODJ{fdhvdu_vkliw_wkuhh}"),
            ("Morse",   "..-. .-.. .- --. / { -- --- .-. ... . }"),
        ]
        eg_frame = tk.Frame(left, bg=BG)
        eg_frame.pack(fill="x")
        for i, (label, val) in enumerate(examples):
            tk.Button(
                eg_frame, text=label, font=("Segoe UI", 9),
                bg=SURFACE2, fg=TEXT, relief="flat", cursor="hand2",
                activebackground=ACCENT2, activeforeground="white",
                padx=8, pady=4,
                command=lambda v=val: self._load_example(v)
            ).grid(row=i // 2, column=i % 2, padx=3, pady=3, sticky="ew")
        eg_frame.columnconfigure(0, weight=1)
        eg_frame.columnconfigure(1, weight=1)

        # Stats
        stats_frame = tk.Frame(left, bg=BG)
        stats_frame.pack(fill="x", pady=(12, 0))
        self.stat_total = self._stat_card(stats_frame, "0", "Decoded", 0)
        self.stat_flags = self._stat_card(stats_frame, "0", "Flags",   1)
        stats_frame.columnconfigure(0, weight=1)
        stats_frame.columnconfigure(1, weight=1)

        # ── RIGHT PANEL ──
        right = tk.Frame(main, bg=BG)
        right.grid(row=0, column=1, sticky="nsew")

        hdr = tk.Frame(right, bg=BG)
        hdr.pack(fill="x", pady=(0, 6))
        tk.Label(hdr, text="Results", font=("Segoe UI", 12, "bold"),
                 bg=BG, fg=TEXT).pack(side="left")
        self.status_lbl = tk.Label(hdr, text="", font=("Segoe UI", 9),
                                   bg=BG, fg=MUTED)
        self.status_lbl.pack(side="left", padx=10)

        # Flag highlight box
        self.flag_frame = tk.Frame(right, bg=GREEN_DIM,
                                   highlightthickness=1, highlightbackground=GREEN)
        flag_inner = tk.Frame(self.flag_frame, bg=GREEN_DIM)
        flag_inner.pack(fill="x", padx=12, pady=8)
        tk.Label(flag_inner, text="FLAG FOUND", font=("Segoe UI", 8, "bold"),
                 bg=GREEN_DIM, fg=GREEN).pack(anchor="w")
        self.flag_method_lbl = tk.Label(flag_inner, text="",
                                        font=("Segoe UI", 9), bg=GREEN_DIM, fg="#3ddc6e")
        self.flag_method_lbl.pack(anchor="w")
        self.flag_val_lbl = tk.Label(flag_inner, text="",
                                     font=("Consolas", 13, "bold"),
                                     bg=GREEN_DIM, fg=GREEN,
                                     wraplength=560, justify="left")
        self.flag_val_lbl.pack(anchor="w", pady=(4, 0))

        # Results table
        list_frame = tk.Frame(right, bg=BG)
        list_frame.pack(fill="both", expand=True)

        cols = ("method", "decoded", "flag")
        self.tree = ttk.Treeview(list_frame, columns=cols,
                                 show="headings", selectmode="browse")
        self.tree.heading("method",  text="Method")
        self.tree.heading("decoded", text="Decoded Output")
        self.tree.heading("flag",    text="")
        self.tree.column("method",  width=180, minwidth=140, stretch=False)
        self.tree.column("decoded", width=340, minwidth=200)
        self.tree.column("flag",    width=70,  minwidth=70,  stretch=False)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview",
            background=SURFACE, foreground=TEXT,
            fieldbackground=SURFACE, rowheight=28,
            font=MONO, borderwidth=0)
        style.configure("Treeview.Heading",
            background=SURFACE2, foreground=MUTED,
            font=("Segoe UI", 9, "bold"), relief="flat", borderwidth=0)
        style.map("Treeview",
            background=[("selected", ACCENT2)],
            foreground=[("selected", "white")])

        self.tree.tag_configure("hit",  background="#1a3a26", foreground=GREEN)
        self.tree.tag_configure("even", background=SURFACE)
        self.tree.tag_configure("odd",  background=SURFACE2)

        vsb = ttk.Scrollbar(list_frame, orient="vertical",
                            command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", self._copy_selected)

        tk.Label(right, text="Double-click any row to copy decoded text",
                 font=("Segoe UI", 8), bg=BG, fg=MUTED).pack(anchor="w", pady=(4, 0))

    # ── Helpers ──

    def _label(self, parent, text):
        tk.Label(parent, text=text, font=("Segoe UI", 9, "bold"),
                 bg=BG, fg=MUTED).pack(anchor="w", pady=(6, 2))

    def _entry(self, parent, var, placeholder=""):
        e = tk.Entry(parent, textvariable=var, font=MONO_LG,
                     bg=SURFACE, fg=TEXT, insertbackground=ACCENT,
                     relief="flat", highlightthickness=1,
                     highlightbackground=BORDER, highlightcolor=ACCENT)
        e.pack(fill="x", pady=(0, 6), ipady=6)
        return e

    def _stat_card(self, parent, value, label, col):
        f = tk.Frame(parent, bg=SURFACE, padx=12, pady=8)
        f.grid(row=0, column=col, padx=4, sticky="ew")
        val_lbl = tk.Label(f, text=value, font=("Segoe UI", 20, "bold"),
                           bg=SURFACE, fg=ACCENT)
        val_lbl.pack()
        tk.Label(f, text=label, font=("Segoe UI", 9),
                 bg=SURFACE, fg=MUTED).pack()
        return val_lbl

    def _load_example(self, val):
        self.cipher_text.delete("1.0", "end")
        self.cipher_text.insert("1.0", val)

    def _clear(self):
        self.cipher_text.delete("1.0", "end")
        self.flag_var.set("FLAG{")
        self.vig_var.set("")
        self.flag_frame.pack_forget()
        for row in self.tree.get_children():
            self.tree.delete(row)
        self.stat_total.config(text="0")
        self.stat_flags.config(text="0", fg=MUTED)
        self.status_lbl.config(text="")
        self._results_cache = []

    def _run_decode(self):
        ct = self.cipher_text.get("1.0", "end").strip()
        if not ct:
            messagebox.showwarning("Input needed", "Please enter a ciphertext.")
            return
        self.decode_btn.config(state="disabled", text="  Decoding...")
        self.status_lbl.config(text="Running 40+ decoders...", fg=YELLOW)
        threading.Thread(
            target=self._decode_thread,
            args=(ct, self.flag_var.get(), self.vig_var.get()),
            daemon=True
        ).start()

    def _decode_thread(self, ct, flag_fmt, vig_key):
        results = auto_decode(ct, flag_fmt, vig_key)
        self.root.after(0, lambda: self._show_results(results))

    def _show_results(self, results):
        self._results_cache = results
        for row in self.tree.get_children():
            self.tree.delete(row)

        flag_hits = [r for r in results if r["flag_found"]]

        self.stat_total.config(text=str(len(results)))
        self.stat_flags.config(
            text=str(len(flag_hits)),
            fg=GREEN if flag_hits else MUTED
        )

        if flag_hits:
            best = flag_hits[0]
            self.flag_method_lbl.config(text=f"Method: {best['method']}")
            self.flag_val_lbl.config(text=best["decoded"])
            self.flag_frame.pack(fill="x", pady=(0, 8))
        else:
            self.flag_frame.pack_forget()

        for i, r in enumerate(results[:60]):
            preview = r["decoded"][:80] + ("..." if len(r["decoded"]) > 80 else "")
            flag_marker = "* FLAG" if r["flag_found"] else ""
            tag = "hit" if r["flag_found"] else ("even" if i % 2 == 0 else "odd")
            self.tree.insert("", "end",
                             values=(r["method"], preview, flag_marker),
                             tags=(tag,))

        self.status_lbl.config(
            text=f"{len(results)} results  |  {len(flag_hits)} flag match(es)",
            fg=GREEN if flag_hits else MUTED
        )
        self.decode_btn.config(state="normal", text="  Decode  ->")

    def _copy_selected(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        idx = self.tree.index(sel[0])
        if idx < len(self._results_cache):
            self.root.clipboard_clear()
            self.root.clipboard_append(self._results_cache[idx]["decoded"])
            self.status_lbl.config(text="Copied to clipboard!", fg=YELLOW)


# ─────────────────────────────────────────────
#  CLI FALLBACK
# ─────────────────────────────────────────────

def cli():
    print("""
+-------------------------------------------+
|        CTF AUTO DECODER  v2.0             |
|   Detects & decodes any cipher/encoding   |
+-------------------------------------------+
""")
    flag_format = input("Enter flag format (e.g. FLAG{ or CTF{ or leave blank): ").strip()
    ciphertext  = input("Enter ciphertext: ").strip()
    vig_key     = input("Vigenere key (leave blank to skip): ").strip()

    if not ciphertext:
        print("No ciphertext provided.")
        return

    print("\nAttempting all decoders...\n")
    results = auto_decode(ciphertext, flag_format, vig_key)

    if not results:
        print("No valid decodings found.")
        return

    flag_results = [r for r in results if r["flag_found"]]

    if flag_results:
        print(f"FLAG FOUND in {len(flag_results)} result(s):\n")
        for r in flag_results:
            print(f"  [{r['method']}]  {r['decoded']}\n")

    print(f"All decodings ({len(results)} total):\n")
    for i, r in enumerate(results[:20], 1):
        marker = " <- FLAG" if r["flag_found"] else ""
        preview = r["decoded"][:80] + ("..." if len(r["decoded"]) > 80 else "")
        print(f"  {i:>2}. [{r['method']}]{marker}\n      {preview}\n")


# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    try:
        root = tk.Tk()
        app = CTFDecoderGUI(root)
        root.mainloop()
    except Exception:
        cli()
