#!/usr/bin/env python3
"""
OpenHax 1.x 1.0a — [C] AC Kondo
A single-file Nintendo 3DS homebrew/modding utility.

Features:
- Binary hex viewer/editor (open, edit bytes, save as)
- Validating ExeFS inspector, extractor, replacer, and SHA-256 verification
- Optional ARM/Thumb assembler using Keystone Engine
- Texture-pack ZIP builder and merger
- Read-only CIA header/section inspector

This tool does not decrypt, resign, or bypass protections on commercial titles.
Use it with files you own or are authorized to modify.

Copyright: [C] 1999-2026 AC Kondo.
Nintendo 3DS platform credit: [C] 1985-2026 Nintendo. Nintendo and Nintendo 3DS
are trademarks of Nintendo; this is an unofficial, unaffiliated community tool.

Optional assembler dependency:
    python -m pip install keystone-engine

Standard library only for all other features.
"""
from __future__ import annotations

import hashlib
import os
import struct
import tempfile
import zipfile
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_NAME = "OpenHax 1.x 1.0a"
EXEFS_HEADER_SIZE = 0x200
EXEFS_ENTRY_COUNT = 10
EXEFS_ENTRY_SIZE = 0x10
EXEFS_DATA_ALIGN = 0x200


def align(value: int, boundary: int) -> int:
    return (value + boundary - 1) // boundary * boundary


def read_file(path: str | Path) -> bytes:
    return Path(path).read_bytes()


def write_file(path: str | Path, data: bytes) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def exefs_hash_offset(entry_index: int) -> int:
    """Return the 0x20-byte digest slot for an ExeFS directory entry."""
    if not 0 <= entry_index < EXEFS_ENTRY_COUNT:
        raise ValueError("ExeFS entry index must be between 0 and 9.")
    # Digest slots are stored in reverse directory-entry order.
    return EXEFS_HEADER_SIZE - 0x20 * (entry_index + 1)


def parse_exefs(data: bytes, *, require_aligned_offsets: bool = True):
    """Parse and validate an ExeFS image without modifying it."""
    if len(data) < EXEFS_HEADER_SIZE:
        raise ValueError(
            f"ExeFS image is too small: {len(data):#x} bytes; "
            f"at least {EXEFS_HEADER_SIZE:#x} bytes are required."
        )

    entries = []
    seen_names = set()
    occupied = []

    for index in range(EXEFS_ENTRY_COUNT):
        pos = index * EXEFS_ENTRY_SIZE
        raw_name, size, offset = struct.unpack_from("<8sII", data, pos)

        if raw_name == b"\0" * 8:
            # An unused directory slot must not claim any data.
            if size != 0 or offset != 0:
                raise ValueError(
                    f"ExeFS directory slot {index} has no filename but "
                    "contains a non-zero size or offset."
                )
            continue

        if b"\0" in raw_name:
            name_bytes, padding = raw_name.split(b"\0", 1)
            if any(padding):
                raise ValueError(
                    f"ExeFS entry {index} has non-zero bytes after its "
                    "filename terminator."
                )
        else:
            name_bytes = raw_name

        try:
            name = name_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError(f"ExeFS entry {index} has a non-ASCII filename.") from exc

        if not name or any(ch in name for ch in ("/", "\\", ":")):
            raise ValueError(f"ExeFS entry {index} has an invalid filename.")
        if name in seen_names:
            raise ValueError(f"ExeFS contains duplicate filename {name!r}.")
        seen_names.add(name)

        if require_aligned_offsets and offset % EXEFS_DATA_ALIGN:
            raise ValueError(
                f"ExeFS entry {name!r} has unaligned data offset "
                f"{offset:#x}; expected 0x{EXEFS_DATA_ALIGN:X}-byte alignment."
            )

        start = EXEFS_HEADER_SIZE + offset
        end = start + size
        if end < start or start > len(data) or end > len(data):
            raise ValueError(
                f"ExeFS entry {name!r} points outside the image "
                f"(offset={offset:#x}, size={size:#x}, image={len(data):#x})."
            )

        if size:
            occupied.append((start, end, name))

        entries.append({
            "index": index,
            "name": name,
            "size": size,
            "offset": offset,
            "start": start,
            "end": end,
        })

    occupied.sort()
    for previous, current in zip(occupied, occupied[1:]):
        if current[0] < previous[1]:
            raise ValueError(
                f"ExeFS entries {previous[2]!r} and {current[2]!r} overlap."
            )

    return entries


def verify_exefs_hashes(data: bytes):
    """Return per-entry SHA-256 verification results."""
    entries = parse_exefs(data)
    results = []
    for entry in entries:
        expected = hashlib.sha256(data[entry["start"]:entry["end"]]).digest()
        slot = exefs_hash_offset(entry["index"])
        stored = data[slot:slot + 0x20]
        results.append({
            "name": entry["name"],
            "index": entry["index"],
            "valid": stored == expected,
            "stored": stored.hex(),
            "computed": expected.hex(),
        })
    return results


def replace_exefs_file(data: bytes, entry_name: str, replacement: bytes) -> bytes:
    """Replace one ExeFS file and rebuild aligned offsets and its SHA-256 digest."""
    entries = parse_exefs(data)
    wanted = next((entry for entry in entries if entry["name"] == entry_name), None)
    if wanted is None:
        raise ValueError(f"ExeFS entry {entry_name!r} was not found.")

    if not isinstance(replacement, (bytes, bytearray, memoryview)):
        raise TypeError("Replacement content must be bytes-like.")
    replacement = bytes(replacement)

    payloads = {
        entry["name"]: data[entry["start"]:entry["end"]]
        for entry in entries
    }
    payloads[entry_name] = replacement

    # Preserve the original physical file ordering, not merely directory order.
    physical_entries = sorted(entries, key=lambda entry: (entry["offset"], entry["index"]))
    header = bytearray(data[:EXEFS_HEADER_SIZE])
    rebuilt_data = bytearray()

    for entry in physical_entries:
        payload = payloads[entry["name"]]
        new_offset = align(len(rebuilt_data), EXEFS_DATA_ALIGN)
        if new_offset > len(rebuilt_data):
            rebuilt_data.extend(b"\0" * (new_offset - len(rebuilt_data)))

        struct.pack_into(
            "<8sII",
            header,
            entry["index"] * EXEFS_ENTRY_SIZE,
            entry["name"].encode("ascii").ljust(8, b"\0"),
            len(payload),
            new_offset,
        )
        rebuilt_data.extend(payload)

        digest_slot = exefs_hash_offset(entry["index"])
        header[digest_slot:digest_slot + 0x20] = hashlib.sha256(payload).digest()

    # Keep the original ExeFS image size when the rebuilt files still fit.
    # If the replacement grows beyond it, extend to the next data alignment.
    original_data_size = len(data) - EXEFS_HEADER_SIZE
    target_data_size = max(original_data_size, align(len(rebuilt_data), EXEFS_DATA_ALIGN))
    if len(rebuilt_data) < target_data_size:
        rebuilt_data.extend(b"\0" * (target_data_size - len(rebuilt_data)))

    result = bytes(header) + bytes(rebuilt_data)

    # Fail closed if the rebuilt image does not pass the same structural checks.
    rebuilt_entries = parse_exefs(result)
    rebuilt_target = next(entry for entry in rebuilt_entries if entry["name"] == entry_name)
    if result[rebuilt_target["start"]:rebuilt_target["end"]] != replacement:
        raise RuntimeError("Internal ExeFS verification failed after replacement.")
    if not all(item["valid"] for item in verify_exefs_hashes(result)):
        raise RuntimeError("Internal ExeFS SHA-256 verification failed after replacement.")

    return result


def inspect_cia_header(data: bytes):
    if len(data) < 0x20:
        raise ValueError("File is too small to contain a CIA header.")
    header_size, cert_size, ticket_size, tmd_size, meta_size, content_size = struct.unpack_from(
        "<6I", data, 0
    )
    offsets = {}
    cursor = align(header_size, 0x40)
    offsets["certificate"] = (cursor, cert_size)
    cursor = align(cursor + cert_size, 0x40)
    offsets["ticket"] = (cursor, ticket_size)
    cursor = align(cursor + ticket_size, 0x40)
    offsets["TMD"] = (cursor, tmd_size)
    cursor = align(cursor + tmd_size, 0x40)
    offsets["content"] = (cursor, content_size)
    cursor = align(cursor + content_size, 0x40)
    offsets["metadata"] = (cursor, meta_size)
    return {
        "header_size": header_size, "cert_size": cert_size,
        "ticket_size": ticket_size, "tmd_size": tmd_size,
        "meta_size": meta_size, "content_size": content_size,
        "offsets": offsets, "file_size": len(data),
    }


class HexTab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=8)
        self.path = None
        self.data = bytearray()
        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(0, 6))
        ttk.Button(bar, text="Open binary…", command=self.open_file).pack(side="left")
        ttk.Button(bar, text="Save As…", command=self.save_as).pack(side="left", padx=5)
        ttk.Button(bar, text="Apply byte edit", command=self.apply_edit).pack(side="left")
        self.info = ttk.Label(bar, text="No file loaded")
        self.info.pack(side="right")
        self.view = tk.Text(self, wrap="none", height=22, font=("Courier New", 10))
        self.view.pack(fill="both", expand=True)
        self.view.insert("1.0", "Open a binary file to inspect its bytes.\n")
        edit = ttk.LabelFrame(self, text="Edit one byte")
        edit.pack(fill="x", pady=(7, 0))
        ttk.Label(edit, text="Offset (hex):").pack(side="left", padx=(6, 2))
        self.offset = ttk.Entry(edit, width=12)
        self.offset.pack(side="left")
        ttk.Label(edit, text="New byte (hex):").pack(side="left", padx=(10, 2))
        self.byte = ttk.Entry(edit, width=6)
        self.byte.pack(side="left")
        ttk.Label(edit, text="Example: offset 1A0, byte FF").pack(side="left", padx=10)

    def open_file(self):
        path = filedialog.askopenfilename(title="Open binary")
        if not path:
            return
        try:
            self.data = bytearray(read_file(path))
            self.path = path
            self.refresh()
        except Exception as exc:
            messagebox.showerror("OpenHax", str(exc))

    def refresh(self):
        self.view.delete("1.0", "end")
        for base in range(0, len(self.data), 16):
            chunk = self.data[base:base + 16]
            hexpart = " ".join(f"{b:02X}" for b in chunk)
            asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            self.view.insert("end", f"{base:08X}  {hexpart:<47}  |{asciipart}|\n")
        self.info.config(text=f"{Path(self.path).name if self.path else 'Untitled'} • {len(self.data):,} bytes")

    def apply_edit(self):
        try:
            offset = int(self.offset.get().strip().removeprefix("0x"), 16)
            value = int(self.byte.get().strip().removeprefix("0x"), 16)
            if not 0 <= offset < len(self.data):
                raise ValueError("Offset is outside the loaded file.")
            if not 0 <= value <= 255:
                raise ValueError("Byte value must be between 00 and FF.")
            self.data[offset] = value
            self.refresh()
        except Exception as exc:
            messagebox.showerror("Byte edit", str(exc))

    def save_as(self):
        if not self.data:
            messagebox.showinfo("Hex editor", "Open a file first.")
            return
        path = filedialog.asksaveasfilename(title="Save edited binary", defaultextension=".bin")
        if path:
            try:
                write_file(path, self.data)
                self.path = path
                self.refresh()
                messagebox.showinfo("Hex editor", "Binary saved.")
            except Exception as exc:
                messagebox.showerror("Save", str(exc))


class ExeFSTab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=8)
        self.path = None
        self.data = None
        self.names = {}

        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Open ExeFS…", command=self.open_file).pack(side="left")
        ttk.Button(bar, text="Extract selected…", command=self.extract).pack(side="left", padx=5)
        ttk.Button(bar, text="Replace selected…", command=self.replace).pack(side="left")
        ttk.Button(bar, text="Verify SHA-256", command=self.verify_hashes).pack(side="left", padx=5)

        columns = ("name", "size", "offset", "hash")
        self.tree = ttk.Treeview(self, columns=columns, show="headings", height=14)
        self.tree.heading("name", text="Filename")
        self.tree.heading("size", text="Size (bytes)")
        self.tree.heading("offset", text="Data offset")
        self.tree.heading("hash", text="SHA-256")
        self.tree.column("name", width=150, anchor="w")
        self.tree.column("size", width=120, anchor="e")
        self.tree.column("offset", width=120, anchor="e")
        self.tree.column("hash", width=110, anchor="center")
        self.tree.pack(fill="both", expand=True)

        self.status = ttk.Label(self, text="Open an ExeFS image to inspect its entries.")
        self.status.pack(anchor="w", pady=(6, 0))

    def _populate(self):
        entries = parse_exefs(self.data)
        self.tree.delete(*self.tree.get_children())
        self.names = {}
        hash_results = {
            item["index"]: item for item in verify_exefs_hashes(self.data)
        }
        for entry in entries:
            iid = str(entry["index"])
            self.names[iid] = entry["name"]
            hash_item = hash_results[entry["index"]]
            hash_label = "OK" if hash_item["valid"] else "MISMATCH"
            self.tree.insert(
                "", "end", iid=iid,
                values=(
                    entry["name"],
                    f'{entry["size"]:,}',
                    f'0x{entry["offset"]:X}',
                    hash_label,
                ),
            )
        valid_count = sum(item["valid"] for item in hash_results.values())
        total = len(hash_results)
        self.status.config(
            text=f"{Path(self.path).name} • {len(entries)} entries • "
                 f"{valid_count}/{total} SHA-256 hashes valid • {len(self.data):,} bytes"
        )

    def open_file(self):
        path = filedialog.askopenfilename(
            title="Open ExeFS",
            filetypes=[("ExeFS / binary", "*.bin *.exefs"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            data = read_file(path)
            parse_exefs(data)  # Validate before replacing the currently loaded image.
            self.path, self.data = path, data
            self._populate()
        except Exception as exc:
            messagebox.showerror("ExeFS", str(exc))

    def selected_entry(self):
        selected = self.tree.selection()
        if not selected:
            raise ValueError("Select an ExeFS entry first.")
        return self.names[selected[0]]

    def extract(self):
        if self.data is None:
            messagebox.showinfo("ExeFS", "Open an ExeFS image first.")
            return
        try:
            name = self.selected_entry()
            entry = next(e for e in parse_exefs(self.data) if e["name"] == name)
            path = filedialog.asksaveasfilename(
                title=f"Extract {name}", initialfile=name
            )
            if path:
                write_file(path, self.data[entry["start"]:entry["end"]])
                messagebox.showinfo("ExeFS", f"Extracted {name}.")
        except Exception as exc:
            messagebox.showerror("Extract", str(exc))

    def replace(self):
        if self.data is None or not self.path:
            messagebox.showinfo("ExeFS", "Open an ExeFS image first.")
            return
        try:
            name = self.selected_entry()
            replacement_path = filedialog.askopenfilename(
                title=f"Choose replacement for {name}"
            )
            if not replacement_path:
                return
            replacement = read_file(replacement_path)
            updated = replace_exefs_file(self.data, name, replacement)

            out = filedialog.asksaveasfilename(
                title="Save patched ExeFS",
                initialfile=Path(self.path).stem + "_patched.exefs",
                defaultextension=".exefs",
                filetypes=[("ExeFS", "*.exefs"), ("Binary", "*.bin"), ("All files", "*.*")],
            )
            if not out:
                return

            # Write to a temporary sibling first, then atomically replace the target.
            target = Path(out)
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(
                prefix=target.name + ".", suffix=".tmp", dir=str(target.parent)
            )
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(updated)
                    stream.flush()
                    os.fsync(stream.fileno())
                check = Path(temp_name).read_bytes()
                parse_exefs(check)
                if not all(item["valid"] for item in verify_exefs_hashes(check)):
                    raise RuntimeError("Saved ExeFS failed SHA-256 verification.")
                os.replace(temp_name, target)
            except Exception:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
                raise

            self.path, self.data = str(target), updated
            self._populate()
            messagebox.showinfo(
                "ExeFS",
                f"Patched ExeFS saved and verified.\nReplaced: {name}\n"
                f"New size: {len(replacement):,} bytes",
            )
        except Exception as exc:
            messagebox.showerror("Replace", str(exc))

    def verify_hashes(self):
        if self.data is None:
            messagebox.showinfo("ExeFS", "Open an ExeFS image first.")
            return
        try:
            results = verify_exefs_hashes(self.data)
            good = [item["name"] for item in results if item["valid"]]
            bad = [item["name"] for item in results if not item["valid"]]
            self._populate()
            if bad:
                messagebox.showwarning(
                    "ExeFS SHA-256 verification",
                    f"{len(good)} valid, {len(bad)} mismatched.\n\n"
                    "Mismatched entries:\n" + "\n".join(bad),
                )
            else:
                messagebox.showinfo(
                    "ExeFS SHA-256 verification",
                    f"All {len(good)} ExeFS file hash(es) are valid.",
                )
        except Exception as exc:
            messagebox.showerror("ExeFS verification", str(exc))


class AssemblerTab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=8)
        self.mode = tk.StringVar(value="ARM")
        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(0, 6))
        ttk.Label(bar, text="Architecture:").pack(side="left")
        ttk.Combobox(bar, textvariable=self.mode, values=("ARM", "THUMB"), state="readonly", width=10).pack(side="left", padx=5)
        ttk.Button(bar, text="Assemble", command=self.assemble).pack(side="left", padx=5)
        ttk.Button(bar, text="Save bytes…", command=self.save).pack(side="left")
        self.source = tk.Text(self, height=12, font=("Courier New", 11))
        self.source.pack(fill="both", expand=True)
        self.source.insert("1.0", "; Example (Keystone required):\nmov r0, #1\nbx lr\n")
        ttk.Label(self, text="Output bytes (hex)").pack(anchor="w", pady=(8, 2))
        self.output = tk.Text(self, height=5, font=("Courier New", 10))
        self.output.pack(fill="x")
        self.machine_code = b""

    def assemble(self):
        try:
            from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM, KS_MODE_THUMB
            mode = KS_MODE_ARM if self.mode.get() == "ARM" else KS_MODE_THUMB
            engine = Ks(KS_ARCH_ARM, mode)
            encoding, count = engine.asm(self.source.get("1.0", "end-1c"))
            self.machine_code = bytes(encoding)
            self.output.delete("1.0", "end")
            self.output.insert("1.0", self.machine_code.hex(" ").upper() + f"\n\n{count} instruction(s), {len(self.machine_code)} byte(s)")
        except ImportError:
            messagebox.showerror("Assembler", "Keystone is not installed.\nRun: python -m pip install keystone-engine")
        except Exception as exc:
            messagebox.showerror("Assembler", str(exc))

    def save(self):
        if not self.machine_code:
            messagebox.showinfo("Assembler", "Assemble some instructions first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".bin", initialfile="arm_patch.bin")
        if path:
            write_file(path, self.machine_code)
            messagebox.showinfo("Assembler", "Machine code saved.")


class TextureTab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=8)
        self.folder = None
        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Choose texture folder…", command=self.choose).pack(side="left")
        ttk.Button(bar, text="Build ZIP pack…", command=self.build).pack(side="left", padx=5)
        ttk.Button(bar, text="Merge ZIP packs…", command=self.merge).pack(side="left")
        self.info = tk.Text(self, height=18, wrap="word")
        self.info.pack(fill="both", expand=True)
        self.info.insert("1.0", "Choose a folder of replacement textures, then build a ZIP pack.\n\nMerge combines ZIP contents by relative path; later archives overwrite earlier files with the same path.")

    def choose(self):
        folder = filedialog.askdirectory(title="Choose texture folder")
        if folder:
            self.folder = Path(folder)
            files = [p for p in self.folder.rglob("*") if p.is_file()]
            self.info.delete("1.0", "end")
            self.info.insert("1.0", f"{self.folder}\n\n{len(files)} file(s)\n")
            for p in files[:500]:
                self.info.insert("end", str(p.relative_to(self.folder)) + "\n")

    def build(self):
        if not self.folder:
            messagebox.showinfo("Texture pack", "Choose a folder first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".zip", initialfile="OpenHax_TexturePack.zip")
        if not path:
            return
        try:
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                for p in self.folder.rglob("*"):
                    if p.is_file():
                        z.write(p, p.relative_to(self.folder).as_posix())
            messagebox.showinfo("Texture pack", f"Created ZIP with {len([p for p in self.folder.rglob('*') if p.is_file()])} file(s).")
        except Exception as exc:
            messagebox.showerror("Texture pack", str(exc))

    def merge(self):
        paths = filedialog.askopenfilenames(title="Select ZIP packs in priority order", filetypes=[("ZIP packs", "*.zip")])
        if not paths:
            return
        out = filedialog.asksaveasfilename(defaultextension=".zip", initialfile="OpenHax_MergedPack.zip")
        if not out:
            return
        try:
            merged = {}
            for path in paths:
                with zipfile.ZipFile(path, "r") as z:
                    for name in z.namelist():
                        if name.endswith("/") or name.startswith("/") or ".." in Path(name).parts:
                            continue
                        merged[name] = z.read(name)
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
                for name, payload in merged.items():
                    z.writestr(name, payload)
            messagebox.showinfo("Texture pack", f"Merged {len(paths)} pack(s), {len(merged)} file(s).")
        except Exception as exc:
            messagebox.showerror("Texture pack", str(exc))


class CIATab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=8)
        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Inspect CIA…", command=self.inspect).pack(side="left")
        ttk.Label(self, text="Read-only structural inspection; no decryption, signing or rebuilding.").pack(side="left", padx=10)
        self.output = tk.Text(self, height=22, wrap="none", font=("Courier New", 10))
        self.output.pack(fill="both", expand=True)

    def inspect(self):
        path = filedialog.askopenfilename(title="Inspect CIA", filetypes=[("CIA files", "*.cia"), ("All files", "*.*")])
        if not path:
            return
        try:
            info = inspect_cia_header(read_file(path))
            lines = [
                f"File: {path}",
                f"File size: {info['file_size']:,} bytes",
                f"Header size: {info['header_size']:#x}",
                "",
                "Section sizes:",
                f"  Certificates: {info['cert_size']:,}",
                f"  Ticket:       {info['ticket_size']:,}",
                f"  TMD:          {info['tmd_size']:,}",
                f"  Content:      {info['content_size']:,}",
                f"  Metadata:     {info['meta_size']:,}",
                "",
                "Calculated section offsets (0x40 alignment):",
            ]
            for name, (offset, size) in info["offsets"].items():
                lines.append(f"  {name:12s} offset={offset:#010x} size={size:#010x}")
            self.output.delete("1.0", "end")
            self.output.insert("1.0", "\n".join(lines))
        except Exception as exc:
            messagebox.showerror("CIA inspector", str(exc))


class OpenHaxApp:
    def __init__(self, root):
        self.root = root
        root.title(f"{APP_NAME} — AC Kondo Software")
        root.geometry("900x650")
        root.minsize(720, 520)
        root.configure(bg="#121826")
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TFrame", background="#121826")
        style.configure("TLabel", background="#121826", foreground="#e6edf7")
        style.configure("TLabelframe", background="#121826", foreground="#e6edf7")
        style.configure("TLabelframe.Label", background="#121826", foreground="#e6edf7")
        style.configure("TButton", padding=6)
        header = ttk.Frame(root, padding=(12, 10))
        header.pack(fill="x")
        ttk.Label(header, text="OPENHAX", font=("TkDefaultFont", 22, "bold")).pack(side="left")
        ttk.Label(header, text="3DS MODDING TOOLKIT  •  AC KONDO SOFTWARE", font=("TkDefaultFont", 9)).pack(side="left", padx=14, pady=(8, 0))
        tabs = ttk.Notebook(root)
        tabs.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        tabs.add(HexTab(tabs), text="Hex Editor")
        tabs.add(ExeFSTab(tabs), text="ExeFS")
        tabs.add(AssemblerTab(tabs), text="ARM ASM")
        tabs.add(TextureTab(tabs), text="Texture Packs")
        tabs.add(CIATab(tabs), text="CIA Inspector")
        footer = ttk.Label(root, text="[C] 1999-2026 AC Kondo  •  [C] 1985-2026 Nintendo (3DS platform credit)  •  OpenHax 1.x 1.0a  •  Unofficial tool; not affiliated with Nintendo.", anchor="w")
        footer.pack(fill="x", padx=12, pady=(0, 8))


def main():
    root = tk.Tk()
    OpenHaxApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()