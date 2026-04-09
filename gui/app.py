"""
Tkinter GUI for the AES-256-GCM Secure Messenger.

Layout (after login)::

    +----------+---------------------------------------+
    |          |  Chat with Bob                        |
    | Contacts |  messages ...          [View Steps]   |  <-- resizable
    |          |  [message entry]       [Send]         |       sash
    |          +---------------------------------------+
    |          | [Algorithm Steps] | [Attack Simulation]|
    |          |  (scrollable trace / attack reports)   |
    +----------+---------------------------------------+

Both horizontal (contacts | right) and vertical (chat | tabs) sashes
are draggable.
"""

import time
import tkinter as tk
from tkinter import ttk, messagebox

from models import (USERS, authenticate, MessageServer, Message,
                    AttackSimulator, get_shared_key, get_dh_trace)
from crypto import DiffieHellman


# ===================================================================== #
#  Application                                                           #
# ===================================================================== #

class Application(tk.Tk):
    """Root window -- switches between Login and Main screens."""

    def __init__(self):
        super().__init__()
        self.title("AES-256-GCM Secure Messenger")
        self.geometry("1260x860")
        self.minsize(960, 640)
        self.server = MessageServer()
        self.current_user = None
        self._show_login()

    def _clear(self):
        for w in self.winfo_children():
            w.destroy()

    def _show_login(self):
        self._clear()
        self.current_user = None
        LoginFrame(self, on_login=self._on_login).pack(fill="both",
                                                        expand=True)

    def _on_login(self, user):
        self.current_user = user
        self._clear()
        MainFrame(self, user, self.server,
                  on_logout=self._show_login).pack(fill="both", expand=True)


# ===================================================================== #
#  Login                                                                 #
# ===================================================================== #

class LoginFrame(ttk.Frame):

    def __init__(self, parent, *, on_login):
        super().__init__(parent)
        self._on_login = on_login
        self._build()

    def _build(self):
        c = ttk.Frame(self)
        c.place(relx=0.5, rely=0.45, anchor="center")

        ttk.Label(c, text="AES-256-GCM Secure Messenger",
                  font=("TkDefaultFont", 20, "bold")).pack(pady=(0, 5))
        ttk.Label(c, text="End-to-end encrypted messaging demo",
                  font=("TkDefaultFont", 10),
                  foreground="#5f6368").pack(pady=(0, 25))

        ttk.Label(c, text="User ID:").pack(anchor="w")
        self._id = tk.StringVar(value="1")
        ttk.Combobox(c, textvariable=self._id,
                     values=["1", "2", "3", "4"],
                     state="readonly", width=30).pack(pady=(0, 12))

        ttk.Label(c, text="Password:").pack(anchor="w")
        self._pw = ttk.Entry(c, show="*", width=33)
        self._pw.pack(pady=(0, 15))
        self._pw.bind("<Return>", lambda _: self._go())
        self._pw.focus_set()

        ttk.Button(c, text="Login", command=self._go).pack(pady=(0, 10))
        self._err = ttk.Label(c, foreground="red")
        self._err.pack()

        ttk.Separator(c, orient="horizontal").pack(fill="x", pady=15)
        ttk.Label(c, text="Demo credentials",
                  font=("TkDefaultFont", 10, "bold")).pack(pady=(0, 5))
        for uid, u in USERS.items():
            ttk.Label(c,
                      text=f"ID {uid}:  {u.name:<8s}  pw = {u.password}",
                      font=("TkFixedFont", 9)).pack(anchor="w")

    def _go(self):
        try:
            uid = int(self._id.get())
        except ValueError:
            self._err.config(text="Choose a valid ID"); return
        user = authenticate(uid, self._pw.get())
        if user:
            self._on_login(user)
        else:
            self._err.config(text="Wrong password -- see hints below")


# ===================================================================== #
#  Main screen                                                           #
# ===================================================================== #

class MainFrame(ttk.Frame):

    def __init__(self, parent, user, server, *, on_logout):
        super().__init__(parent)
        self._user = user
        self._server = server
        self._on_logout = on_logout
        self._contact = None
        self._target_msg: Message | None = None
        self._build()

    # ----------------------------------------------------------------- #
    #  Layout                                                            #
    # ----------------------------------------------------------------- #

    def _build(self):
        # -- top bar -------------------------------------------------- #
        top = ttk.Frame(self)
        top.pack(fill="x", padx=8, pady=6)
        ttk.Label(
            top,
            text=f"Logged in as:  {self._user.name}  (ID {self._user.id})",
            font=("TkDefaultFont", 11, "bold")).pack(side="left")
        ttk.Button(top, text="Logout",
                   command=self._on_logout).pack(side="right")
        tk.Button(
            top, text="  View My Keys  ",
            font=("TkDefaultFont", 9, "bold"),
            bg="#e8f0fe", fg="#1a73e8", relief="groove", cursor="hand2",
            command=self._show_my_keys).pack(side="right", padx=8)
        ttk.Separator(self, orient="horizontal").pack(fill="x")

        # -- outer horizontal PanedWindow: contacts | right ----------- #
        h_pw = tk.PanedWindow(
            self, orient=tk.HORIZONTAL, sashwidth=7,
            sashrelief=tk.RAISED, bg="#c0c0c0", opaqueresize=True)
        h_pw.pack(fill="both", expand=True, padx=4, pady=4)

        # contacts
        contact_lf = ttk.LabelFrame(h_pw, text="Contacts")
        self._build_contacts(contact_lf)
        h_pw.add(contact_lf, minsize=150, width=185)

        # -- inner vertical PanedWindow: chat | bottom tabs ----------- #
        v_pw = tk.PanedWindow(
            h_pw, orient=tk.VERTICAL, sashwidth=7,
            sashrelief=tk.RAISED, bg="#c0c0c0", opaqueresize=True)
        h_pw.add(v_pw, minsize=500)

        # chat area
        chat_lf = ttk.LabelFrame(v_pw, text="Chat")
        self._build_chat(chat_lf)
        v_pw.add(chat_lf, minsize=180, height=340)

        # bottom notebook (Algorithm Steps + Attack Simulation)
        self._notebook = ttk.Notebook(v_pw)
        step_tab = ttk.Frame(self._notebook)
        self._build_step_viewer(step_tab)
        self._notebook.add(step_tab, text="  Algorithm Steps  ")

        attack_tab = ttk.Frame(self._notebook)
        self._build_attacker_panel(attack_tab)
        self._notebook.add(attack_tab, text="  Attack Simulation  ")

        v_pw.add(self._notebook, minsize=180)

    # ----------------------------------------------------------------- #
    #  Contacts                                                          #
    # ----------------------------------------------------------------- #

    def _build_contacts(self, parent):
        self._clist = tk.Listbox(
            parent, font=("TkDefaultFont", 12),
            selectmode="single", activestyle="none",
            exportselection=False)
        self._contacts: list = []
        for uid, u in USERS.items():
            if uid != self._user.id:
                self._clist.insert("end", f" {u.name} (ID {uid})")
                self._contacts.append(u)
        self._clist.pack(fill="both", expand=True, padx=4, pady=4)
        self._clist.bind("<<ListboxSelect>>", self._on_contact)

    def _on_contact(self, _e):
        sel = self._clist.curselection()
        if not sel:
            return
        self._contact = self._contacts[sel[0]]
        self._chat_hdr.config(
            text=f"Conversation with {self._contact.name}")
        # show the shared AES key for this pair
        dh = get_dh_trace(self._user.id, self._contact.id)
        self._key_info.config(
            text=f"Shared AES-256 Key (via DH):  {dh['aes_key']}")
        self._refresh_chat()

    # ----------------------------------------------------------------- #
    #  Chat                                                              #
    # ----------------------------------------------------------------- #

    def _build_chat(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(2, weight=1)  # message area stretches

        self._chat_hdr = ttk.Label(
            parent, text="  << Select a contact >>",
            font=("TkDefaultFont", 12, "bold"))
        self._chat_hdr.grid(row=0, column=0, sticky="ew", padx=6, pady=(4, 0))

        # key info line (shown when a contact is selected)
        self._key_info = ttk.Label(
            parent, text="",
            font=("TkFixedFont", 8), foreground="#5f6368")
        self._key_info.grid(row=1, column=0, sticky="ew", padx=6, pady=(0, 4))

        # messages
        mid = ttk.Frame(parent)
        mid.grid(row=2, column=0, sticky="nsew", padx=6, pady=(0, 4))
        mid.columnconfigure(0, weight=1); mid.rowconfigure(0, weight=1)

        self._chat = tk.Text(
            mid, wrap="word", state="disabled",
            font=("TkDefaultFont", 10), spacing1=3, spacing3=3,
            relief="sunken", bd=1)
        sb = ttk.Scrollbar(mid, command=self._chat.yview)
        self._chat["yscrollcommand"] = sb.set
        self._chat.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")

        self._chat.tag_configure(
            "sent", foreground="#1a73e8",
            font=("TkDefaultFont", 10, "bold"))
        self._chat.tag_configure(
            "recv", foreground="#188038",
            font=("TkDefaultFont", 10, "bold"))
        self._chat.tag_configure(
            "ts", foreground="#9aa0a6", font=("TkDefaultFont", 8))
        self._chat.tag_configure(
            "body", font=("TkDefaultFont", 10), lmargin1=10, lmargin2=10)

        # input row
        row = ttk.Frame(parent)
        row.grid(row=3, column=0, sticky="ew", padx=6, pady=(0, 6))
        row.columnconfigure(0, weight=1)

        self._entry = ttk.Entry(row, font=("TkDefaultFont", 12))
        self._entry.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self._entry.bind("<Return>", lambda _: self._send())

        tk.Button(
            row, text="  Send  ", font=("TkDefaultFont", 11, "bold"),
            bg="#1a73e8", fg="white", activebackground="#1558b0",
            activeforeground="white", relief="raised", cursor="hand2",
            command=self._send).grid(row=0, column=1)

    def _refresh_chat(self):
        if not self._contact:
            return
        ct = self._chat
        ct.config(state="normal"); ct.delete("1.0", "end")
        for w in ct.winfo_children():
            w.destroy()

        msgs = self._server.get_conversation(
            self._user.id, self._contact.id)

        if not msgs:
            ct.insert("end", "  No messages yet. Send the first one!\n")

        for msg in msgs:
            sender = USERS[msg.sender_id]
            tag = "sent" if msg.sender_id == self._user.id else "recv"
            ts = time.strftime("%H:%M:%S", time.localtime(msg.timestamp))

            ct.insert("end", f"[{sender.name}] ", tag)
            ct.insert("end", f"{ts}  ", "ts")

            btn = tk.Button(
                ct, text="View Steps", font=("TkDefaultFont", 8),
                bg="#e8f0fe", fg="#1a73e8", relief="groove",
                cursor="hand2",
                command=lambda m=msg: self._select_msg(m))
            ct.window_create("end", window=btn, padx=4)
            ct.insert("end", "\n")
            ct.insert("end", f"{msg.plaintext}\n\n", "body")

        ct.config(state="disabled"); ct.see("end")

    def _send(self):
        if not self._contact:
            messagebox.showinfo("Info", "Select a contact first."); return
        text = self._entry.get().strip()
        if not text:
            return
        self._entry.delete(0, "end")
        msg = self._server.send_message(
            self._user, self._contact, text)
        self._refresh_chat()
        self._select_msg(msg)

    def _select_msg(self, msg: Message):
        """Set *msg* as the target for both step viewer and attacker."""
        self._target_msg = msg
        self._show_trace(msg.trace)
        self._update_attack_target()
        self._notebook.select(0)        # switch to Algorithm Steps tab

    # ----------------------------------------------------------------- #
    #  View My Keys popup                                                #
    # ----------------------------------------------------------------- #

    def _show_my_keys(self):
        """Open a Toplevel showing the current user's DH key pair."""
        u = self._user
        win = tk.Toplevel(self)
        win.title(f"Diffie-Hellman Keys -- {u.name}")
        win.geometry("780x560")

        f = ttk.Frame(win)
        f.pack(fill="both", expand=True, padx=8, pady=8)

        txt = tk.Text(f, wrap="word", font=("TkFixedFont", 9),
                      bg="#fafafa", relief="sunken", bd=1)
        sb = ttk.Scrollbar(f, command=txt.yview)
        txt["yscrollcommand"] = sb.set
        txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        txt.tag_configure("h1", font=("TkDefaultFont", 14, "bold"),
                          foreground="#1a73e8", spacing3=6)
        txt.tag_configure("h2", font=("TkDefaultFont", 11, "bold"),
                          foreground="#188038", spacing1=8, spacing3=4)
        txt.tag_configure("lbl", font=("TkDefaultFont", 10, "bold"))
        txt.tag_configure("val", font=("TkFixedFont", 9),
                          foreground="#c5221f", lmargin1=15, lmargin2=15)
        txt.tag_configure("note", font=("TkDefaultFont", 9, "italic"),
                          foreground="#5f6368")

        txt.insert("end",
                   f"Diffie-Hellman Key Pair for {u.name} "
                   f"(ID {u.id})\n\n", "h1")

        txt.insert("end", "DH Parameters\n", "h2")
        txt.insert("end", "Prime p (2048-bit, RFC 3526 Group 14):\n", "lbl")
        txt.insert("end",
                   DiffieHellman.format_key(DiffieHellman.P) + "\n\n", "val")
        txt.insert("end", "Generator g:  ", "lbl")
        txt.insert("end", f"{DiffieHellman.G}\n\n", "val")

        txt.insert("end", f"{u.name}'s Private Key  (SECRET)\n", "h2")
        txt.insert("end",
                   DiffieHellman.format_key(u.dh.private_key) + "\n\n", "val")

        txt.insert("end", f"{u.name}'s Public Key  (shared openly)\n", "h2")
        txt.insert("end",
                   DiffieHellman.format_key(u.dh.public_key) + "\n\n", "val")

        txt.insert("end", "Math\n", "h2")
        txt.insert("end",
                   "public_key = g ^ private_key  mod p\n"
                   "           = 2 ^ private_key  mod p\n\n", "val")

        txt.insert("end", "Shared keys with other users\n", "h2")
        for uid, other in USERS.items():
            if uid == u.id:
                continue
            dh = get_dh_trace(u.id, uid)
            txt.insert("end", f"\n  {u.name} <-> {other.name}:\n", "lbl")
            txt.insert("end",
                       f"  shared_secret = {other.name}_pub ^ "
                       f"{u.name}_priv  mod p\n", "note")
            txt.insert("end",
                       f"  AES-256 key   = SHA-256(shared_secret)\n"
                       f"                = {dh['aes_key']}\n", "val")

        txt.insert("end",
                   "\nNote: keys are generated fresh each session. "
                   "Real protocols (TLS 1.3) use ephemeral DH for "
                   "forward secrecy.\n", "note")

        txt.config(state="disabled")

    # ----------------------------------------------------------------- #
    #  Step viewer                                                       #
    # ----------------------------------------------------------------- #

    def _build_step_viewer(self, parent):
        parent.columnconfigure(0, weight=1); parent.rowconfigure(0, weight=1)
        f = ttk.Frame(parent)
        f.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        f.columnconfigure(0, weight=1); f.rowconfigure(0, weight=1)

        self._stxt = tk.Text(
            f, wrap="word", state="disabled",
            font=("TkDefaultFont", 10), bg="#fafafa",
            relief="sunken", bd=1)
        sb = ttk.Scrollbar(f, command=self._stxt.yview)
        self._stxt["yscrollcommand"] = sb.set
        self._stxt.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")

        for tag, kw in _STEP_TAGS.items():
            self._stxt.tag_configure(tag, **kw)

        self._stxt.config(state="normal")
        self._stxt.insert(
            "end",
            'Send a message or click "View Steps" to see '
            "the AES-GCM algorithm trace here.\n", "desc")
        self._stxt.config(state="disabled")

    def _show_trace(self, trace):
        t = self._stxt
        t.config(state="normal"); t.delete("1.0", "end")
        for w in t.winfo_children():
            w.destroy()
        for step in trace:
            self._render_step(step)
        t.config(state="disabled"); t.see("1.0")

    def _render_step(self, step: dict):
        t = self._stxt

        t.insert("end",
                 f"  Step {step['step']}: {step['title']}\n", "hdr")
        t.insert("end", f"Location: {step['location']}\n", "loc")
        t.insert("end", f"{step['description']}\n\n", "desc")

        for k, v in step.get("data", {}).items():
            t.insert("end", f"{k}:  ", "lbl")
            t.insert("end", f"{v}\n", "val")

        # AES blocks
        for blk in step.get("aes_blocks", []):
            t.insert("end",
                     f"\n  CTR Block {blk['block_index']}:\n", "sub")
            t.insert("end",
                     f"    Counter:  {blk['counter_block']}\n", "det")
            t.insert("end",
                     f"    AES(CTR): {blk['encrypted_counter']}\n", "det")
            t.insert("end",
                     f"    Data in:  {blk['data_block']}\n", "det")
            t.insert("end",
                     f"    Data out: {blk['result_block']}\n", "det")
            btn = tk.Button(
                t, text=" Show AES Rounds ", font=("TkDefaultFont", 8),
                bg="#e8f0fe", fg="#1a73e8", relief="groove",
                cursor="hand2",
                command=lambda b=blk: _open_aes_detail(self, b))
            t.insert("end", "    ")
            t.window_create("end", window=btn)
            t.insert("end", "\n")

        # GHASH
        for gs in step.get("ghash_steps", []):
            t.insert("end", f"\n  GHASH iter {gs['step']}:\n", "sub")
            t.insert("end", f"    X_i:    {gs['block']}\n", "det")
            t.insert("end", f"    Y_prev: {gs['y_before']}\n", "det")
            t.insert("end", f"    XOR:    {gs['xor_result']}\n", "det")
            t.insert("end", f"    Y_new:  {gs['y_after']}\n", "det")

        # round keys
        rkeys = step.get("round_keys", [])
        if rkeys:
            t.insert("end",
                     "\n  Key Schedule (15 round keys):\n", "sub")
            for i, rk in enumerate(rkeys):
                t.insert("end", f"    Round {i:2d}: {rk}\n", "det")

        t.insert("end", "\n" + "\u2500" * 72 + "\n\n", "sep")

    # ----------------------------------------------------------------- #
    #  Attack simulation panel                                           #
    # ----------------------------------------------------------------- #

    def _build_attacker_panel(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(1, weight=1)

        # -- top: target info + buttons ------------------------------- #
        top = ttk.Frame(parent)
        top.grid(row=0, column=0, sticky="ew", padx=6, pady=(6, 2))

        self._atk_label = ttk.Label(
            top,
            text="Send a message first, then simulate attacks on it.",
            font=("TkDefaultFont", 10, "italic"),
            foreground="#5f6368")
        self._atk_label.pack(anchor="w", pady=(0, 6))

        # button row
        btn_frame = ttk.Frame(top)
        btn_frame.pack(fill="x")

        attacks = [
            ("Tamper Ciphertext", self._atk_ct),
            ("Tamper AAD",        self._atk_aad),
            ("Forge Tag",         self._atk_tag),
            ("Replay Attack",     self._atk_replay),
            ("Nonce Reuse",       self._atk_nonce),
            ("Brute Force Info",  self._atk_brute),
        ]
        for text, cmd in attacks:
            tk.Button(
                btn_frame, text=f"  {text}  ",
                font=("TkDefaultFont", 9),
                bg="#fce8e6", fg="#c5221f", activebackground="#f5c6c2",
                relief="groove", cursor="hand2",
                command=cmd,
            ).pack(side="left", padx=3, pady=2)

        # -- results area --------------------------------------------- #
        res = ttk.Frame(parent)
        res.grid(row=1, column=0, sticky="nsew", padx=6, pady=(4, 6))
        res.columnconfigure(0, weight=1); res.rowconfigure(0, weight=1)

        self._atxt = tk.Text(
            res, wrap="word", state="disabled",
            font=("TkDefaultFont", 10), bg="#fff8f6",
            relief="sunken", bd=1)
        sb = ttk.Scrollbar(res, command=self._atxt.yview)
        self._atxt["yscrollcommand"] = sb.set
        self._atxt.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")

        self._atxt.tag_configure(
            "ahdr", font=("TkDefaultFont", 11, "bold"),
            foreground="#c5221f", spacing1=6, spacing3=3,
            lmargin1=5, lmargin2=5)
        self._atxt.tag_configure(
            "abody", font=("TkFixedFont", 9),
            lmargin1=15, lmargin2=15, spacing3=2)
        self._atxt.tag_configure(
            "aok", font=("TkDefaultFont", 11, "bold"),
            foreground="#188038", spacing1=8, spacing3=4,
            lmargin1=5, lmargin2=5)
        self._atxt.tag_configure(
            "abad", font=("TkDefaultFont", 11, "bold"),
            foreground="#c5221f", spacing1=8, spacing3=4,
            lmargin1=5, lmargin2=5)
        self._atxt.tag_configure(
            "asep", font=("TkDefaultFont", 2), foreground="#f5c6c2")

    def _update_attack_target(self):
        if not self._target_msg:
            return
        m = self._target_msg
        sender = USERS[m.sender_id].name
        receiver = USERS[m.receiver_id].name
        self._atk_label.config(
            text=(f'Target: "{m.plaintext}"  '
                  f'({sender} -> {receiver})  '
                  f'CT={m.ciphertext.hex(" ")[:32]}...'))

    def _need_target(self) -> bool:
        if self._target_msg:
            return True
        messagebox.showinfo(
            "No target",
            "Send or select a message first.")
        return False

    def _show_attack_report(self, sections: list[dict]):
        """Render attack report sections into the attack text widget."""
        t = self._atxt
        t.config(state="normal"); t.delete("1.0", "end")

        for sec in sections:
            heading = sec["heading"]
            # pick colour based on heading content
            if "BLOCKED" in heading:
                tag = "aok"
            elif "VULNERABLE" in heading or "DANGER" in heading:
                tag = "abad"
            else:
                tag = "ahdr"
            t.insert("end", heading + "\n", tag)
            t.insert("end", sec["body"] + "\n", "abody")
            t.insert("end", "\u2500" * 60 + "\n", "asep")

        t.config(state="disabled"); t.see("1.0")
        self._notebook.select(1)        # switch to Attack tab

    # -- attack button handlers -------------------------------------- #

    def _atk_ct(self):
        if not self._need_target(): return
        key = get_shared_key(self._target_msg.sender_id,
                             self._target_msg.receiver_id)
        self._show_attack_report(
            AttackSimulator.run_tamper_ciphertext(self._target_msg, key))

    def _atk_aad(self):
        if not self._need_target(): return
        key = get_shared_key(self._target_msg.sender_id,
                             self._target_msg.receiver_id)
        self._show_attack_report(
            AttackSimulator.run_tamper_aad(self._target_msg, key))

    def _atk_tag(self):
        if not self._need_target(): return
        key = get_shared_key(self._target_msg.sender_id,
                             self._target_msg.receiver_id)
        self._show_attack_report(
            AttackSimulator.run_forge_tag(self._target_msg, key))

    def _atk_replay(self):
        if not self._need_target(): return
        key = get_shared_key(self._target_msg.sender_id,
                             self._target_msg.receiver_id)
        self._show_attack_report(
            AttackSimulator.run_replay(self._target_msg, key))

    def _atk_nonce(self):
        if not self._need_target(): return
        key = get_shared_key(self._target_msg.sender_id,
                             self._target_msg.receiver_id)
        self._show_attack_report(
            AttackSimulator.run_nonce_reuse(self._target_msg, key))

    def _atk_brute(self):
        self._show_attack_report(AttackSimulator.run_brute_force())


# ===================================================================== #
#  Shared text-tag definitions for the step viewer                       #
# ===================================================================== #

_STEP_TAGS: dict[str, dict] = {
    "hdr":  dict(font=("TkDefaultFont", 11, "bold"),
                 background="#e8f0fe", foreground="#1a73e8",
                 spacing1=8, spacing3=4, lmargin1=5, lmargin2=5),
    "loc":  dict(font=("TkDefaultFont", 9, "italic"),
                 foreground="#5f6368", lmargin1=15, lmargin2=15),
    "desc": dict(font=("TkDefaultFont", 10),
                 lmargin1=15, lmargin2=15, spacing3=4),
    "lbl":  dict(font=("TkDefaultFont", 9, "bold"),
                 lmargin1=25, lmargin2=25),
    "val":  dict(font=("TkFixedFont", 9), foreground="#c5221f",
                 lmargin1=25, lmargin2=40),
    "sub":  dict(font=("TkDefaultFont", 10, "bold"),
                 foreground="#5f6368", lmargin1=25, lmargin2=25,
                 spacing1=4, spacing3=2),
    "det":  dict(font=("TkFixedFont", 8), foreground="#5f6368",
                 lmargin1=35, lmargin2=45),
    "sep":  dict(font=("TkDefaultFont", 2), foreground="#dadce0"),
}


# ===================================================================== #
#  AES round-detail popup                                                #
# ===================================================================== #

def _open_aes_detail(parent, block_info: dict):
    """Open a Toplevel showing round-by-round AES-256 state matrices."""
    win = tk.Toplevel(parent)
    win.title(
        f"AES-256 Round Details -- Block {block_info['block_index']}")
    win.geometry("720x620")

    f = ttk.Frame(win)
    f.pack(fill="both", expand=True, padx=6, pady=6)
    txt = tk.Text(f, wrap="word", font=("TkFixedFont", 9),
                  bg="#fafafa", spacing1=1, spacing3=1)
    sb = ttk.Scrollbar(f, command=txt.yview)
    txt["yscrollcommand"] = sb.set
    txt.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")

    txt.tag_configure("title", font=("TkDefaultFont", 12, "bold"),
                      foreground="#1a73e8")
    txt.tag_configure("rhdr", font=("TkDefaultFont", 10, "bold"),
                      foreground="#188038", spacing1=6)
    txt.tag_configure("op", font=("TkDefaultFont", 9, "bold"))

    txt.insert("end",
               f"Block {block_info['block_index']}   "
               f"Counter: {block_info['counter_block']}\n\n", "title")

    for rd in block_info.get("rounds", []):
        txt.insert("end", f"--- Round {rd['round']} ---\n", "rhdr")
        if "input" in rd:
            txt.insert("end", "Input State:\n", "op")
            txt.insert("end", rd["input"] + "\n\n")
        for key, label in [
            ("after_sub_bytes",       "After SubBytes"),
            ("after_shift_rows",      "After ShiftRows"),
            ("after_mix_columns",     "After MixColumns"),
            ("after_add_round_key",   "After AddRoundKey"),
            ("after_inv_shift_rows",  "After InvShiftRows"),
            ("after_inv_sub_bytes",   "After InvSubBytes"),
            ("after_inv_mix_columns", "After InvMixColumns"),
        ]:
            if key in rd:
                txt.insert("end", f"{label}:\n", "op")
                txt.insert("end", rd[key] + "\n\n")

    txt.config(state="disabled")
