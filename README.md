# Python-Cryptography-Tool
# CTF Auto Decoder

A lightweight Python toolkit with a dark-themed **Tkinter GUI** (plus automatic CLI fallback) designed to automatically detect and decode **40+ common CTF ciphers and encodings**—with **zero external dependencies**.

## Features

- **40+ Ciphers & Encodings:** Automatically attempts decoding across Base64, Caesar, XOR, ROT13, Morse, Vigenère, and more, including multi-layer chaining and entropy analysis.
- **Flag Detection:** Accepts a custom flag format (e.g., `FLAG{...}`) and highlights matches in a dedicated **"FLAG FOUND"** panel.
- **Dark-Themed Desktop GUI:** Built with Tkinter, featuring quick-example presets, stat cards, and a scrollable results table.
- **Non-Blocking Execution:** Runs decoding in a background thread to keep the interface responsive.
- **Zero Dependencies:** Uses only Python's built-in standard library (`base64`, `re`, `math`, `urllib`, `tkinter`, etc.)—no `pip install` required.
- **Automatic CLI Fallback:** Seamlessly switches to a terminal interface if Tkinter is unavailable.

## Tech Stack

- **Language:** Python 3 (Standard Library)
- **Interface:** Tkinter (Desktop GUI), CLI Fallback, HTML/CSS (Web UI)

## Getting Started

### Prerequisites
Make sure you have Python 3 installed:
```bash
python3 --version
