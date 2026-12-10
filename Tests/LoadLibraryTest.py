#!/usr/bin/env python3
# Generates minimal PE32+ x86-64 DLLs for LoadLibraryTest.c, no Windows toolchain needed
#
#   C.dll  exports Mul(a, b) = a * b
#   B.dll  exports Add(a, b) = a + b, Mul -> forwarded to C.Mul, Pid() -> KERNEL32!GetCurrentProcessId
#   A.dll  imports B!Add, B!Mul, B!Nope (not exported), KERNEL32!GetCurrentProcessId
#          exports Twice(a) = Add(a, a), Square(a) = Mul(a, a), Pid(), Missing() -> B!Nope,
#          Table: 8 bytes, absolute address of Twice (DIR64 relocation)
#   D.dll, E.dll  Loop forwarded to each other (a loop of forwards)
#   B.dll  also exports Mul2 -> forwarded by ordinal to C.#1
#   A.dll  also imports B by ordinal #1 (Add) and #99 (does not exist):
#          TwiceByOrdinal(a) = B#1(a, a), MissingOrdinal() -> B!#99
#   F.dll  delay-imports B!Add: DelayedTwice(a) = Add(a, a), DelayHandle: the module handle slot of B
#   G.dll, H.dll  stripped relocations, both at ImageBase 0x200000000: Answer() = 42, Self: address of Answer
#   S.dll  SectionAlignment 0x200 (below the page size): Seven() = 7
#   T.dll  reads the TEB: GetSelf() = gs:[0x30], GetLimit() = gs:[0x10], GetThread() = gs:[0x48],
#          Big() has a frame of 20 KB and Huge() of 4 MB, both through __chkstk of MSVC (byte for byte),
#          GetLastErrorInline() = gs:[0x68], GetPeb() = gs:[0x60], GetTlsSlot0() = gs:[0x1480]
#   U.dll  static TLS (template 0x1122334455667788, 8 bytes of zero fill): GetTls(), SetTls(v), GetZero(),
#          a TLS callback and DllMain, both report to TEST.dll!Note(who, reason): callback 1, DllMain 2
#   W.dll  imports U!GetTls, DllMain reports as 3
#   V.dll  DllMain reports as 4 and returns FALSE
#   X.dll  unwind information (.pdata/.xdata) for FrameBridgeTest.c: Outer(callback, value) has a frame pointer,
#          pushes, a save by MOV and a dynamic allocation only the frame pointer describes, and calls Middle(),
#          whose body is a chained fragment calling callback(value); Trap() is a leaf without .pdata (ud2);
#          Split(callback, value) is split as MSVC does: its body is a second entry of .pdata, not chained, that
#          repeats the operations of the prolog at offset 0; Steps(value) = value + 5 loads two constants through
#          the stack (push imm8, pop) as the Intel compiler does and ends with the epilogue of MSVC (mov rsp, r11);
#          Dispatch(value) calls Steps(value) by a tail call through a register, as dispatchers of Intel do
#   Y.dll  exceptions for ExceptionTest.c, language handlers are __C_specific_handler of ntdll.dll and functions of
#          TEST.dll through thunks (Filter, RelayFilter, Finally, Handler), Note(who, value) reports to TEST.dll:
#          Guarded(function, code, flags) calls function(code, flags) inside __try/__except(Filter) with nonvolatile
#          registers set to markers (RBX, RSI, RDI, R12, XMM6) and returns its result or the code of the exception,
#          -1 when a marker changed; Middle(code, flags) calls Thrower() inside __try/__finally(Finally), the inline
#          __finally reports Note(2, 0); Thrower(code, flags) saves RBX, RSI, R12 (push), RDI (save), XMM6, overwrites
#          them and calls RaiseException(code, flags, 0, NULL), continued it reports what it has in them (Note(3, and
#          of all, -1)) and returns 7; Catcher(code, flags) calls Thrower() under Handler and returns its RBX marker,
#          CatchBlock(record) is a consolidation callback: it continues Catcher and raises 0xe0000006 first when
#          ExceptionInformation[1] is set; Nested(code, flags) calls Thrower() under NestedHandler, which reports
#          the code and flags (Note(6), Note(7)) and raises 0xe0000008 while it handles 0xe0000007;
#          Relay(code, flags) calls Middle() inside __try/__except(RelayFilter) and returns the code;
#          leaves without .pdata that fault: Touch(address) reads it, Poke(address, value) writes it, Divide(value,
#          divisor) divides at DivideFault, Stop() is ud2, Overflow() is int 4 (the trap of an overflow),
#          FailFast() is __fastfail (int 0x29), Vector(address,
#          buffer) reads address with 32 bytes of buffer in YMM1 and writes them after, to the next 32 bytes of buffer,
#          Spin(flags) sets flags[1] and waits for flags[0]
#
# usage: LoadLibraryTest.py <output directory>

import os
import struct
import sys

SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT    = 0x200
TEXT_RVA          = 0x1000
DATA_RVA          = 0x2000


def align(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


class Code:
    # Instructions with RIP-relative references, resolved when the data layout is known

    def __init__(self):
        self.bytes = bytearray()
        self.fixups = []  # (offset of rel32, symbol)
        self.labels = {}

    def label(self, name):
        self.labels[name] = len(self.bytes)

    def emit(self, data):
        self.bytes += bytes(data)

    def rip(self, prefix, symbol, suffix=b''):
        # prefix + rel32 + suffix, rel32 is relative to the end of the instruction
        self.emit(prefix)
        self.fixups.append((len(self.bytes), symbol, len(suffix)))
        self.emit(b'\0\0\0\0')
        self.emit(suffix)


def build(name, base, code, imports, exports, data_items, delayed=None, fixed=False, section_alignment=SECTION_ALIGNMENT, tls=None, entry_point=None, pdata=None):
    # imports:    {dll: [function or ordinal, ...]}, IAT entries are symbols "iat:dll!function" ("iat:dll!#n")
    # delayed:    {dll: [function, ...]}, IAT entries "diat:dll!function", the module handle "dhandle:dll"
    # fixed:      stripped relocations, the image works at its ImageBase only
    # tls:        {'template': bytes, 'zero': n, 'callback': label or None}, the index is the symbol "tls:index"
    # entry_point: label of DllMain
    # pdata:      [{'begin', 'end', 'prolog', 'frame': (register, offset / 16), 'codes': [(offset, op, info, [slots])], 'chain': index,
    #               'handler': label, 'flags': UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER, 'scopes': [(begin, end, filter, target)]}]
    #             codes in the order of the prolog, a chained entry refers to an earlier one; the handler data is a scope
    #             table of __C_specific_handler: filter is a label or 1 (EXCEPTION_EXECUTE_HANDLER), target a label or None
    #             (a termination handler)
    # exports:    [(name, ("code", label) | ("forward", "C.Mul") | ("data", item))]
    # data_items: {item: ("pointer", label)}, 8 bytes with DIR64 relocation

    data = bytearray()
    symbols = {}
    relocations = []

    def put(blob, alignment=8):
        while len(data) % alignment:
            data.append(0)
        offset = len(data)
        data.extend(blob)
        return DATA_RVA + offset

    # Import directory: descriptors first, then lookup tables, IAT, names

    dlls = list(imports)
    descriptors = put(b'\0' * 20 * (len(dlls) + 1))
    entries = {}
    for dll in dlls:
        lookup = put(b'\0' * 8 * (len(imports[dll]) + 1))
        iat = put(b'\0' * 8 * (len(imports[dll]) + 1))
        dll_name = put(dll.encode() + b'\0', 2)
        entries[dll] = (lookup, iat, dll_name)
        for index, function in enumerate(imports[dll]):
            if isinstance(function, int):
                entry = 0x8000000000000000 | function
                symbols['iat:%s!#%d' % (dll, function)] = iat + 8 * index
            else:
                entry = put(struct.pack('<H', 0) + function.encode() + b'\0', 2)
                symbols['iat:%s!%s' % (dll, function)] = iat + 8 * index
            struct.pack_into('<Q', data, lookup - DATA_RVA + 8 * index, entry)
            struct.pack_into('<Q', data, iat - DATA_RVA + 8 * index, entry)
    for index, dll in enumerate(dlls):
        lookup, iat, dll_name = entries[dll]
        struct.pack_into('<IIIII', data, descriptors - DATA_RVA + 20 * index, lookup, 0, 0, dll_name, iat)
    import_size = 20 * (len(dlls) + 1)

    # Delayed imports (RVA format): Attributes, DllName, ModuleHandle, IAT, INT, BoundIAT, UnloadIAT, TimeDateStamp

    delayed = delayed or {}
    delay_dlls = list(delayed)
    delay_descriptors = put(b'\0' * 32 * (len(delay_dlls) + 1), 4) if delay_dlls else 0
    for index, dll in enumerate(delay_dlls):
        names = put(b'\0' * 8 * (len(delayed[dll]) + 1))
        iat = put(b'\0' * 8 * (len(delayed[dll]) + 1))
        handle = put(b'\0' * 8)
        dll_name = put(dll.encode() + b'\0', 2)
        symbols['dhandle:' + dll] = handle
        for position, function in enumerate(delayed[dll]):
            hint = put(struct.pack('<H', 0) + function.encode() + b'\0', 2)
            struct.pack_into('<Q', data, names - DATA_RVA + 8 * position, hint)
            symbols['diat:%s!%s' % (dll, function)] = iat + 8 * position
        struct.pack_into('<IIIIIIII', data, delay_descriptors - DATA_RVA + 32 * index, 1, dll_name, handle, iat, names, 0, 0, 0)
    delay_size = 32 * (len(delay_dlls) + 1) if delay_dlls else 0

    # Data items

    for item, (kind, label) in data_items.items():
        symbols['data:' + item] = put(b'\0' * (label if kind == 'zero' else 8))

    # Unwind information and the exception directory

    pdata = pdata or []
    unwind = []
    for entry in pdata:
        codes = []
        for offset, op, info, slots in reversed(entry['codes']):
            codes.append(struct.pack('<BB', offset, op | (info << 4)))
            codes += [struct.pack('<H', slot) for slot in slots]
        count = len(codes)
        if count % 2:
            codes.append(b'\0\0')
        register, scaled = entry.get('frame') or (0, 0)
        chained = entry.get('chain') is not None
        flags = 4 if chained else entry.get('flags', 0)
        blob = struct.pack('<BBBB', 1 | (flags << 3), entry['prolog'], count, register | (scaled << 4)) + b''.join(codes)
        if chained:
            parent = pdata[entry['chain']]
            blob += struct.pack('<III', TEXT_RVA + code.labels[parent['begin']], TEXT_RVA + code.labels[parent['end']], unwind[entry['chain']])
        if entry.get('handler'):
            scopes = entry.get('scopes', [])
            blob += struct.pack('<I', TEXT_RVA + code.labels[entry['handler']])
            if scopes:
                blob += struct.pack('<I', len(scopes))
            for begin, end, filter, target in scopes:
                blob += struct.pack('<IIII', TEXT_RVA + code.labels[begin], TEXT_RVA + code.labels[end],
                                    1 if filter == 1 else TEXT_RVA + code.labels[filter], TEXT_RVA + code.labels[target] if target else 0)
        unwind.append(put(blob, 4))
    exception = put(b''.join(struct.pack('<III', TEXT_RVA + code.labels[entry['begin']], TEXT_RVA + code.labels[entry['end']], rva)
                             for entry, rva in zip(pdata, unwind)), 4) if pdata else 0
    exception_size = 12 * len(pdata)

    # TLS: template, index, callbacks, directory (VAs are filled when code is placed)

    if tls:
        tls_start = put(tls['template'], 8)
        tls_end = tls_start + len(tls['template'])
        symbols['tls:index'] = put(b'\0' * 4, 4)
        tls_callbacks = put(b'\0' * 16)
        tls_directory = put(b'\0' * 40)

    # Export directory, names sorted as Windows requires

    exports = sorted(exports)
    directory = put(b'\0' * 40, 4)
    functions = put(b'\0' * 4 * len(exports), 4)
    names = put(b'\0' * 4 * len(exports), 4)
    ordinals = put(b'\0' * 2 * len(exports), 2)
    module_name = put(name.encode() + b'\0', 1)
    forwards = {}
    for index, (export, (kind, value)) in enumerate(exports):
        string = put(export.encode() + b'\0', 1)
        struct.pack_into('<I', data, names - DATA_RVA + 4 * index, string)
        struct.pack_into('<H', data, ordinals - DATA_RVA + 2 * index, index)
        if kind == 'forward':
            forwards[index] = put(value.encode() + b'\0', 1)
    export_size = DATA_RVA + len(data) - directory
    struct.pack_into('<IIHHIIIIIII', data, directory - DATA_RVA,
                     0, 0, 0, 0, module_name, 1, len(exports), len(exports), functions, names, ordinals)

    # Code RVAs are known now: fill exports and data pointers

    def code_rva(label):
        return TEXT_RVA + code.labels[label]

    for index, (export, (kind, value)) in enumerate(exports):
        if kind == 'code':
            target = code_rva(value)
        elif kind == 'forward':
            target = forwards[index]
        elif kind == 'symbol':
            target = symbols[value]
        else:
            target = symbols['data:' + value]
        struct.pack_into('<I', data, functions - DATA_RVA + 4 * index, target)

    for item, (kind, label) in data_items.items():
        if kind != 'pointer':
            continue
        address = symbols['data:' + item]
        struct.pack_into('<Q', data, address - DATA_RVA, base + code_rva(label))
        if not fixed:
            relocations.append(address)

    if tls:
        fields = [base + tls_start, base + tls_end, base + symbols['tls:index'], base + tls_callbacks]
        struct.pack_into('<QQQQII', data, tls_directory - DATA_RVA, *fields, tls['zero'], 0)
        relocations += [tls_directory + 8 * index for index in range(4)]
        if tls.get('callback'):
            struct.pack_into('<Q', data, tls_callbacks - DATA_RVA, base + code_rva(tls['callback']))
            relocations.append(tls_callbacks)

    # Base relocations, one block per page

    blocks = bytearray()
    pages = {}
    for address in relocations:
        pages.setdefault(address & ~0xfff, []).append(address & 0xfff)
    for page, offsets in sorted(pages.items()):
        items = [(10 << 12) | offset for offset in offsets]
        if len(items) % 2:
            items.append(0)
        blocks += struct.pack('<II', page, 8 + 2 * len(items)) + b''.join(struct.pack('<H', item) for item in items)
    reloc = put(bytes(blocks), 4) if blocks else 0
    reloc_size = len(blocks)

    # Code labels are symbols too (calls inside the image)

    for label, offset in code.labels.items():
        symbols['code:' + label] = TEXT_RVA + offset

    # Resolve RIP-relative references in code

    text = bytearray(code.bytes)
    for offset, symbol, tail in code.fixups:
        target = symbols[symbol]
        end = TEXT_RVA + offset + 4 + tail
        struct.pack_into('<i', text, offset, target - end)

    # Headers

    text_raw = align(len(text), FILE_ALIGNMENT)
    data_raw = align(len(data), FILE_ALIGNMENT)
    headers_size = 0x400
    image_size = DATA_RVA + align(len(data), SECTION_ALIGNMENT)

    dos = bytearray(64)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3c, 64)

    coff = struct.pack('<HHIIIHH', 0x8664, 2, 0, 0, 0, 240, 0x2023 if fixed else 0x2022)

    directories = [(0, 0)] * 16
    directories[0] = (directory, export_size)
    directories[1] = (descriptors, import_size)
    directories[3] = (exception, exception_size)
    directories[5] = (reloc, reloc_size)
    directories[13] = (delay_descriptors, delay_size)
    if tls:
        directories[9] = (tls_directory, 40)

    optional = struct.pack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII',
                           0x20b, 14, 0, text_raw, data_raw, 0, code_rva(entry_point) if entry_point else 0, TEXT_RVA, base,
                           section_alignment, FILE_ALIGNMENT, 6, 0, 0, 0, 6, 0, 0,
                           image_size, headers_size, 0, 3, 0x0140,
                           0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b''.join(struct.pack('<II', rva, size) for rva, size in directories)
    assert len(optional) == 240

    sections = struct.pack('<8sIIIIIIHHI', b'.text', len(text), TEXT_RVA, text_raw, headers_size, 0, 0, 0, 0, 0x60000020)
    sections += struct.pack('<8sIIIIIIHHI', b'.data', len(data), DATA_RVA, data_raw, headers_size + text_raw, 0, 0, 0, 0, 0xC0000040)

    header = bytes(dos) + b'PE\0\0' + coff + optional + sections
    image = header + b'\0' * (headers_size - len(header))
    image += bytes(text) + b'\0' * (text_raw - len(text))
    image += bytes(data) + b'\0' * (data_raw - len(data))
    return image


def main():
    output = sys.argv[1]
    os.makedirs(output, exist_ok=True)

    # C.dll: Mul(a, b)

    code = Code()
    code.label('Mul')
    code.emit(b'\x89\xc8\x0f\xaf\xc2\xc3')               # mov eax, ecx; imul eax, edx; ret
    images = {'C.dll': build('C.dll', 0x10000000, code, {}, [('Mul', ('code', 'Mul'))], {})}

    # B.dll: Add(a, b), Mul -> C.Mul, Pid() -> KERNEL32!GetCurrentProcessId

    code = Code()
    code.label('Add')
    code.emit(b'\x8d\x04\x11\xc3')                       # lea eax, [rcx + rdx]; ret
    code.label('Pid')
    code.rip(b'\xff\x25', 'iat:KERNEL32.dll!GetCurrentProcessId')  # jmp [rip + iat]
    images['B.dll'] = build('B.dll', 0x10000000, code,
                            {'KERNEL32.dll': ['GetCurrentProcessId']},
                            [('Add', ('code', 'Add')), ('Mul', ('forward', 'C.Mul')), ('Mul2', ('forward', 'C.#1')), ('Pid', ('code', 'Pid'))], {})

    # A.dll

    code = Code()
    code.label('Twice')
    code.emit(b'\x48\x83\xec\x28\x89\xca')               # sub rsp, 40; mov edx, ecx
    code.rip(b'\xff\x15', 'iat:B.dll!Add')               # call [rip + iat]
    code.emit(b'\x48\x83\xc4\x28\xc3')                   # add rsp, 40; ret
    code.label('Square')
    code.emit(b'\x48\x83\xec\x28\x89\xca')
    code.rip(b'\xff\x15', 'iat:B.dll!Mul')
    code.emit(b'\x48\x83\xc4\x28\xc3')
    code.label('Pid')
    code.rip(b'\xff\x25', 'iat:KERNEL32.dll!GetCurrentProcessId')
    code.label('Missing')
    code.rip(b'\xff\x25', 'iat:B.dll!Nope')
    code.label('TwiceByOrdinal')
    code.emit(b'\x48\x83\xec\x28\x89\xca')
    code.rip(b'\xff\x15', 'iat:B.dll!#1')
    code.emit(b'\x48\x83\xc4\x28\xc3')
    code.label('MissingOrdinal')
    code.rip(b'\xff\x25', 'iat:B.dll!#99')
    images['A.dll'] = build('A.dll', 0x10000000, code,
                            {'B.dll': ['Add', 'Mul', 'Nope', 1, 99], 'KERNEL32.dll': ['GetCurrentProcessId']},
                            [('Twice', ('code', 'Twice')), ('Square', ('code', 'Square')), ('Pid', ('code', 'Pid')),
                             ('Missing', ('code', 'Missing')), ('Table', ('data', 'Table')),
                             ('TwiceByOrdinal', ('code', 'TwiceByOrdinal')), ('MissingOrdinal', ('code', 'MissingOrdinal'))],
                            {'Table': ('pointer', 'Twice')})

    # D.dll and E.dll: a loop of forwards, D.Loop -> E.Loop -> D.Loop

    images['D.dll'] = build('D.dll', 0x10000000, Code(), {}, [('Loop', ('forward', 'E.Loop'))], {})
    images['E.dll'] = build('E.dll', 0x10000000, Code(), {}, [('Loop', ('forward', 'D.Loop'))], {})

    # F.dll: delayed import of B!Add

    code = Code()
    code.label('DelayedTwice')
    code.emit(b'\x48\x83\xec\x28\x89\xca')
    code.rip(b'\xff\x15', 'diat:B.dll!Add')
    code.emit(b'\x48\x83\xc4\x28\xc3')
    images['F.dll'] = build('F.dll', 0x10000000, code, {}, [('DelayedTwice', ('code', 'DelayedTwice')), ('DelayHandle', ('symbol', 'dhandle:B.dll'))], {},
                            delayed={'B.dll': ['Add']})

    # G.dll and H.dll: stripped relocations, the same ImageBase

    for name in ('G.dll', 'H.dll'):
        code = Code()
        code.label('Answer')
        code.emit(b'\xb8\x2a\x00\x00\x00\xc3')     # mov eax, 42; ret
        images[name] = build(name, 0x200000000, code, {}, [('Answer', ('code', 'Answer')), ('Self', ('data', 'Self'))],
                             {'Self': ('pointer', 'Answer')}, fixed=True)

    # S.dll: SectionAlignment below the page size

    code = Code()
    code.label('Seven')
    code.emit(b'\xb8\x07\x00\x00\x00\xc3')         # mov eax, 7; ret
    images['S.dll'] = build('S.dll', 0x10000000, code, {}, [('Seven', ('code', 'Seven'))], {}, section_alignment=0x200)

    # T.dll: TEB and __chkstk

    code = Code()
    code.label('Chkstk')
    code.emit(bytes.fromhex('4883ec10' '4c891424' '4c895c2408' '4d33db' '4c8d542418' '4c2bd0' '4d0f42d3'
                            '654c8b1c2510000000' '4d3bd3' '7316' '664181e200f0' '4d8d9b00f0ffff' '41c60300'
                            '4d3bd3' '75f0' '4c8b1424' '4c8b5c2408' '4883c410' 'c3'))
    code.label('GetSelf')
    code.emit(bytes.fromhex('65488b042530000000c3'))          # mov rax, gs:[0x30]; ret
    code.label('GetLimit')
    code.emit(bytes.fromhex('65488b042510000000c3'))          # mov rax, gs:[0x10]; ret
    code.label('GetThread')
    code.emit(bytes.fromhex('658b042548000000c3'))            # mov eax, gs:[0x48]; ret
    code.label('GetLastErrorInline')
    code.emit(bytes.fromhex('658b042568000000c3'))            # mov eax, gs:[0x68]; ret
    code.label('GetPeb')
    code.emit(bytes.fromhex('65488b042560000000c3'))          # mov rax, gs:[0x60]; ret
    code.label('GetTlsSlot0')
    code.emit(bytes.fromhex('65488b042580140000c3'))          # mov rax, gs:[0x1480]; ret
    for label, size in (('Big', 0x5000), ('Huge', 0x400000)):
        code.label(label)
        code.emit(b'\xb8' + struct.pack('<I', size))           # mov eax, size
        code.rip(b'\xe8', 'code:Chkstk')                       # call __chkstk
        code.emit(b'\x48\x29\xc4\xc6\x04\x24\x01')            # sub rsp, rax; mov byte [rsp], 1
        code.emit(b'\x48\x81\xc4' + struct.pack('<I', size))   # add rsp, size
        code.emit(b'\xb8\x01\x00\x00\x00\xc3')                # mov eax, 1; ret
    images['T.dll'] = build('T.dll', 0x10000000, code, {},
                            [(label, ('code', label)) for label in ('GetSelf', 'GetLimit', 'GetThread', 'Big', 'Huge', 'GetLastErrorInline', 'GetPeb', 'GetTlsSlot0')], {})

    # U.dll: static TLS, a TLS callback and DllMain reporting to TEST.dll!Note

    def note(code, who, entry):
        # rdx is the reason already; DllMain also returns TRUE (or FALSE for V)
        if entry is None:
            code.emit(b'\xb9' + struct.pack('<I', who))           # mov ecx, who
            code.rip(b'\xff\x25', 'iat:TEST.dll!Note')            # jmp [rip + iat]
            return
        code.emit(b'\x48\x83\xec\x28')                         # sub rsp, 40
        code.emit(b'\xb9' + struct.pack('<I', who))
        code.rip(b'\xff\x15', 'iat:TEST.dll!Note')               # call [rip + iat]
        code.emit(b'\x48\x83\xc4\x28')                         # add rsp, 40
        code.emit(b'\xb8' + struct.pack('<I', entry) + b'\xc3')  # mov eax, result; ret

    tls_access = bytes.fromhex('654c8b142558000000' '4d8b14c2')     # mov r10, gs:[0x58]; mov r10, [r10 + rax * 8]
    code = Code()
    code.label('Callback')
    note(code, 1, None)
    code.label('DllMain')
    note(code, 2, 1)
    code.label('GetTls')
    code.rip(b'\x8b\x05', 'tls:index')                         # mov eax, [rip + index]
    code.emit(tls_access + bytes.fromhex('498b02c3'))             # mov rax, [r10]; ret
    code.label('SetTls')
    code.rip(b'\x8b\x05', 'tls:index')
    code.emit(tls_access + bytes.fromhex('49890ac3'))             # mov [r10], rcx; ret
    code.label('GetZero')
    code.rip(b'\x8b\x05', 'tls:index')
    code.emit(tls_access + bytes.fromhex('498b4208c3'))           # mov rax, [r10 + 8]; ret
    images['U.dll'] = build('U.dll', 0x10000000, code, {'TEST.dll': ['Note']},
                            [(label, ('code', label)) for label in ('GetTls', 'SetTls', 'GetZero')], {},
                            tls={'template': struct.pack('<Q', 0x1122334455667788), 'zero': 8, 'callback': 'Callback'},
                            entry_point='DllMain')

    code = Code()
    code.label('DllMain')
    note(code, 3, 1)
    code.label('Value')
    code.rip(b'\xff\x25', 'iat:U.dll!GetTls')                  # jmp [rip + iat]
    images['W.dll'] = build('W.dll', 0x10000000, code, {'TEST.dll': ['Note'], 'U.dll': ['GetTls']},
                            [('Value', ('code', 'Value'))], {}, entry_point='DllMain')

    code = Code()
    code.label('DllMain')
    note(code, 4, 0)
    images['V.dll'] = build('V.dll', 0x10000000, code, {'TEST.dll': ['Note']}, [('DllMain', ('code', 'DllMain'))], {}, entry_point='DllMain')

    # X.dll: unwind information for FrameBridgeTest.c

    code = Code()
    code.label('Outer')
    code.emit(b'\x55')                                   # push rbp                   1
    code.emit(b'\x53')                                   # push rbx                   2
    code.emit(b'\x48\x83\xec\x48')                       # sub rsp, 0x48              6
    code.emit(b'\x48\x8d\x6c\x24\x20')                   # lea rbp, [rsp + 0x20]      11
    code.emit(b'\x48\x89\x74\x24\x40')                   # mov [rsp + 0x40], rsi      16
    code.emit(b'\x48\x83\xec\x30')                       # sub rsp, 0x30: dynamic, only rbp describes the frame now
    code.rip(b'\xe8', 'code:Middle')                     # call Middle (rcx, rdx pass through)
    code.emit(b'\x48\x83\xc4\x30')                       # add rsp, 0x30
    code.emit(b'\x48\x8b\x74\x24\x40')                   # mov rsi, [rsp + 0x40]
    code.emit(b'\x48\x83\xc4\x48')                       # add rsp, 0x48
    code.emit(b'\x5b\x5d\xc3')                           # pop rbx; pop rbp; ret
    code.label('OuterEnd')
    code.emit(b'\xcc' * 3)
    code.label('Middle')
    code.emit(b'\x48\x81\xec\x88\x00\x00\x00')           # sub rsp, 0x88              7
    code.label('MiddleBody')
    code.emit(b'\x48\x89\xc8')                           # mov rax, rcx
    code.emit(b'\x48\x89\xd1')                           # mov rcx, rdx
    code.emit(b'\xff\xd0')                               # call rax
    code.emit(b'\x48\x81\xc4\x88\x00\x00\x00')           # add rsp, 0x88
    code.emit(b'\xc3')
    code.label('MiddleEnd')
    code.emit(b'\xcc' * 5)                               # a gap: covered as a leaf
    code.label('Trap')
    code.emit(b'\x0f\x0b\xc3')                           # ud2; ret
    code.label('TrapEnd')
    code.label('Split')
    code.emit(b'\x53')                                   # push rbx                   1
    code.emit(b'\x48\x83\xec\x20')                       # sub rsp, 0x20              5
    code.label('SplitTail')
    code.emit(b'\x48\x89\xc8')                           # mov rax, rcx
    code.emit(b'\x48\x89\xd1')                           # mov rcx, rdx
    code.emit(b'\xff\xd0')                               # call rax
    code.emit(b'\x48\x83\xc4\x20')                       # add rsp, 0x20
    code.emit(b'\x5b\xc3')                               # pop rbx; ret
    code.label('SplitEnd')
    code.label('Steps')
    code.emit(b'\x53')                                   # push rbx                   1
    code.emit(b'\x41\x54')                               # push r12                   3
    code.emit(b'\x48\x83\xec\x28')                       # sub rsp, 0x28              7
    code.emit(b'\x48\x89\x74\x24\x40')                   # mov [rsp + 0x40], rsi      12
    code.emit(b'\x6a\x02\x41\x5c')                       # push 2; pop r12
    code.emit(b'\x6a\x03\x5e')                           # push 3; pop rsi
    code.emit(b'\x48\x89\xc8')                           # mov rax, rcx
    code.emit(b'\x4c\x01\xe0')                           # add rax, r12
    code.emit(b'\x48\x01\xf0')                           # add rax, rsi
    code.emit(b'\x4c\x8d\x5c\x24\x28')                   # lea r11, [rsp + 0x28]
    code.emit(b'\x49\x8b\x73\x18')                       # mov rsi, [r11 + 0x18]
    code.emit(b'\x49\x8b\xe3')                           # mov rsp, r11
    code.emit(b'\x41\x5c\x5b\xc3')                       # pop r12; pop rbx; ret
    code.label('StepsEnd')
    code.label('Dispatch')
    code.emit(b'\x48\x83\xec\x28')                       # sub rsp, 0x28              4
    code.rip(b'\x48\x8d\x15', 'code:Steps')              # lea rdx, [rip + Steps]
    code.emit(b'\x48\x83\xc4\x28')                       # add rsp, 0x28
    code.emit(b'\xff\xe2')                               # jmp rdx
    code.label('DispatchEnd')
    unwind_info = [
        {'begin': 'Outer', 'end': 'OuterEnd', 'prolog': 16, 'frame': (5, 2),
         'codes': [(1, 0, 5, []), (2, 0, 3, []), (6, 2, (0x48 - 8) // 8, []), (11, 3, 0, []), (16, 4, 6, [0x40 // 8])]},
        {'begin': 'Middle', 'end': 'MiddleBody', 'prolog': 7, 'codes': [(7, 1, 0, [0x88 // 8])]},
        {'begin': 'MiddleBody', 'end': 'MiddleEnd', 'prolog': 0, 'codes': [], 'chain': 1},
        {'begin': 'Split', 'end': 'SplitTail', 'prolog': 5, 'codes': [(1, 0, 3, []), (5, 2, (0x20 - 8) // 8, [])]},
        {'begin': 'SplitTail', 'end': 'SplitEnd', 'prolog': 0, 'codes': [(0, 0, 3, []), (0, 2, (0x20 - 8) // 8, [])]},
        {'begin': 'Steps', 'end': 'StepsEnd', 'prolog': 12,
         'codes': [(1, 0, 3, []), (3, 0, 12, []), (7, 2, (0x28 - 8) // 8, []), (12, 4, 6, [0x40 // 8])]},
        {'begin': 'Dispatch', 'end': 'DispatchEnd', 'prolog': 4, 'codes': [(4, 2, (0x28 - 8) // 8, [])]}]
    images['X.dll'] = build('X.dll', 0x10000000, code, {},
                            [(label, ('code', label)) for label in ('Outer', 'OuterEnd', 'Middle', 'MiddleBody', 'MiddleEnd', 'Trap', 'TrapEnd', 'Split', 'Steps', 'StepsEnd', 'Dispatch', 'DispatchEnd')], {},
                            pdata=unwind_info)

    # Y.dll: exceptions for ExceptionTest.c, codes and markers are the same there

    code = Code()
    markers = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555]
    code.label('Guarded')
    code.emit(b'\x53\x56\x57\x41\x54')                   # push rbx; push rsi; push rdi; push r12    1, 2, 3, 5
    code.emit(b'\x48\x83\xec\x38')                       # sub rsp, 0x38              9
    code.emit(b'\x0f\x29\x74\x24\x20')                   # movaps [rsp + 0x20], xmm6  14
    for prefix, marker in zip((b'\x48\xbb', b'\x48\xbe', b'\x48\xbf', b'\x49\xbc', b'\x48\xb8'), markers):
        code.emit(prefix + struct.pack('<Q', marker))     # mov rbx, rsi, rdi, r12, rax, marker
    code.emit(b'\x66\x48\x0f\x6e\xf0')                   # movq xmm6, rax
    code.emit(b'\x48\x89\xc8\x48\x89\xd1\x4c\x89\xc2')       # mov rax, rcx; mov rcx, rdx; mov rdx, r8
    code.label('GuardedTry')
    code.emit(b'\xff\xd0\x90')                           # call rax; nop
    code.label('GuardedTryEnd')
    code.label('GuardedCheck')                           # rax is the result of the call or the code, the markers stay
    for compare, marker in zip((b'\x48\x39\xcb', b'\x48\x39\xce', b'\x48\x39\xcf', b'\x49\x39\xcc'), markers):
        code.emit(b'\x48\xb9' + struct.pack('<Q', marker) + compare)   # mov rcx, marker; cmp rbx, rsi, rdi, r12, rcx
        code.rip(b'\x0f\x85', 'code:GuardedBad')         # jne GuardedBad
    code.emit(b'\x48\xba' + struct.pack('<Q', markers[4]))   # mov rdx, marker
    code.emit(b'\x66\x48\x0f\x7e\xf1\x48\x39\xd1')         # movq rcx, xmm6; cmp rcx, rdx
    code.rip(b'\x0f\x84', 'code:GuardedOut')             # je GuardedOut
    code.label('GuardedBad')
    code.emit(b'\x48\xc7\xc0\xff\xff\xff\xff')             # mov rax, -1
    code.label('GuardedOut')
    code.emit(b'\x0f\x28\x74\x24\x20')                   # movaps xmm6, [rsp + 0x20]
    code.emit(b'\x48\x83\xc4\x38\x41\x5c\x5f\x5e\x5b\xc3')   # add rsp, 0x38; pop r12; pop rdi; pop rsi; pop rbx; ret
    code.label('GuardedExcept')
    code.rip(b'\xe9', 'code:GuardedCheck')                # jmp GuardedCheck
    code.label('GuardedEnd')
    code.label('Middle')
    code.emit(b'\x53\x48\x83\xec\x20')                   # push rbx; sub rsp, 0x20    1, 5
    code.emit(b'\x48\xbb' + struct.pack('<Q', 0x6666666666666666))   # mov rbx, marker of its own
    code.label('MiddleTry')
    code.rip(b'\xe8', 'code:Thrower')                     # call Thrower
    code.emit(b'\x90')                                   # nop
    code.label('MiddleTryEnd')
    code.emit(b'\x89\xc3\xb9\x02\x00\x00\x00\x31\xd2')       # mov ebx, eax; mov ecx, 2; xor edx, edx: the __finally inline
    code.rip(b'\xff\x15', 'iat:TEST.dll!Note')            # call [Note]
    code.emit(b'\x89\xd8\x48\x83\xc4\x20\x5b\xc3')         # mov eax, ebx; add rsp, 0x20; pop rbx; ret
    code.label('MiddleEnd')
    code.label('Thrower')
    code.emit(b'\x53\x56\x41\x54')                       # push rbx; push rsi; push r12    1, 2, 4
    code.emit(b'\x48\x83\xec\x40')                       # sub rsp, 0x40              8
    code.emit(b'\x48\x89\x7c\x24\x38')                   # mov [rsp + 0x38], rdi      13
    code.emit(b'\x0f\x29\x74\x24\x20')                   # movaps [rsp + 0x20], xmm6  18
    for register in (b'\x48\xc7\xc3', b'\x48\xc7\xc6', b'\x48\xc7\xc7', b'\x49\xc7\xc4'):
        code.emit(register + b'\xff\xff\xff\xff')        # mov rbx, rsi, rdi, r12, -1
    code.emit(b'\x66\x0f\x76\xf6')                       # pcmpeqd xmm6, xmm6
    code.emit(b'\x45\x31\xc0\x45\x31\xc9')                # xor r8d, r8d; xor r9d, r9d: RaiseException(code, flags, 0, NULL)
    code.label('ThrowerCall')
    code.rip(b'\xff\x15', 'iat:KERNEL32.dll!RaiseException')
    code.emit(b'\x48\x89\xda\x48\x21\xf2\x48\x21\xfa\x4c\x21\xe2')   # continued: rdx = rbx & rsi & rdi & r12
    code.emit(b'\x66\x48\x0f\x7e\xf0\x48\x21\xc2')         # & xmm6
    code.emit(b'\xb9\x03\x00\x00\x00')                   # mov ecx, 3
    code.rip(b'\xff\x15', 'iat:TEST.dll!Note')
    code.emit(b'\xb8\x07\x00\x00\x00')                   # mov eax, 7
    code.emit(b'\x0f\x28\x74\x24\x20')                   # movaps xmm6, [rsp + 0x20]
    code.emit(b'\x48\x8b\x7c\x24\x38')                   # mov rdi, [rsp + 0x38]
    code.label('ThrowerRelease')
    code.emit(b'\x48\x83\xc4\x40')                       # add rsp, 0x40
    code.label('ThrowerPops')
    code.emit(b'\x41\x5c\x5e\x5b\xc3')                   # pop r12; pop rsi; pop rbx; ret
    code.label('ThrowerEnd')
    code.label('Catcher')
    code.emit(b'\x53\x48\x83\xec\x20')                   # push rbx; sub rsp, 0x20    1, 5
    code.emit(b'\x48\xbb' + struct.pack('<Q', 0x7777777777777777))   # mov rbx, marker
    code.label('CatcherTry')
    code.rip(b'\xe8', 'code:Thrower')                     # call Thrower
    code.emit(b'\x90')                                   # nop
    code.label('CatcherResume')
    code.emit(b'\x48\x89\xd8\x48\x83\xc4\x20\x5b\xc3')     # mov rax, rbx; add rsp, 0x20; pop rbx; ret
    code.label('CatcherEnd')
    code.label('CatchBlock')
    code.emit(b'\x48\x83\xec\x28')                       # sub rsp, 0x28              4
    code.emit(b'\x48\x83\x79\x28\x00')                   # cmp qword [rcx + 0x28], 0: ExceptionInformation[1], rethrow
    code.rip(b'\x0f\x84', 'code:CatchBlockResume')        # je CatchBlockResume
    code.emit(b'\xb9\x06\x00\x00\xe0\x31\xd2\x45\x31\xc0\x45\x31\xc9')   # RaiseException(0xe0000006, 0, 0, NULL)
    code.rip(b'\xff\x15', 'iat:KERNEL32.dll!RaiseException')
    code.label('CatchBlockResume')
    code.rip(b'\x48\x8d\x05', 'code:CatcherResume')       # lea rax, [rip + CatcherResume]
    code.emit(b'\x48\x83\xc4\x28\xc3')                   # add rsp, 0x28; ret
    code.label('CatchBlockEnd')
    code.label('Nested')
    code.emit(b'\x48\x83\xec\x28')                       # sub rsp, 0x28              4
    code.rip(b'\xe8', 'code:Thrower')                     # call Thrower
    code.emit(b'\x90\x48\x83\xc4\x28\xc3')               # nop; add rsp, 0x28; ret
    code.label('NestedEnd')
    code.label('NestedHandler')
    code.emit(b'\x53\x48\x83\xec\x20\x48\x89\xcb')         # push rbx; sub rsp, 0x20    1, 5; mov rbx, rcx (record)
    code.emit(b'\xb9\x06\x00\x00\x00\x8b\x13')             # mov ecx, 6; mov edx, [rbx]: ExceptionCode
    code.rip(b'\xff\x15', 'iat:TEST.dll!Note')
    code.emit(b'\xb9\x07\x00\x00\x00\x8b\x53\x04')         # mov ecx, 7; mov edx, [rbx + 4]: ExceptionFlags
    code.rip(b'\xff\x15', 'iat:TEST.dll!Note')
    code.emit(b'\x81\x3b\x07\x00\x00\xe0')                # cmp dword [rbx], 0xe0000007
    code.rip(b'\x0f\x85', 'code:NestedHandlerSearch')     # jne
    code.emit(b'\xf6\x43\x04\x06')                       # test byte [rbx + 4], EXCEPTION_UNWIND
    code.rip(b'\x0f\x85', 'code:NestedHandlerSearch')     # jnz
    code.emit(b'\xb9\x08\x00\x00\xe0\x31\xd2\x45\x31\xc0\x45\x31\xc9')   # RaiseException(0xe0000008, 0, 0, NULL)
    code.rip(b'\xff\x15', 'iat:KERNEL32.dll!RaiseException')
    code.label('NestedHandlerSearch')
    code.emit(b'\xb8\x01\x00\x00\x00\x48\x83\xc4\x20\x5b\xc3')   # ExceptionContinueSearch; add rsp, 0x20; pop rbx; ret
    code.label('NestedHandlerEnd')
    code.label('Relay')
    code.emit(b'\x48\x83\xec\x28')                       # sub rsp, 0x28              4
    code.label('RelayTry')
    code.rip(b'\xe8', 'code:Middle')                      # call Middle
    code.emit(b'\x90')                                   # nop
    code.label('RelayTryEnd')
    code.emit(b'\x48\x83\xc4\x28\xc3')                   # add rsp, 0x28; ret
    code.label('RelayExcept')
    code.emit(b'\x48\x83\xc4\x28\xc3')                   # add rsp, 0x28; ret: the code is in eax
    code.label('RelayEnd')
    code.label('Touch')
    code.emit(b'\x8b\x01\xc3')                           # mov eax, [rcx]; ret
    code.label('Poke')
    code.emit(b'\x89\x11\xc3')                           # mov [rcx], edx; ret
    code.label('Divide')
    code.emit(b'\x89\xc8\x41\x89\xd0\x99')               # mov eax, ecx; mov r8d, edx; cdq
    code.label('DivideFault')
    code.emit(b'\x41\xf7\xf8\xc3')                       # idiv r8d; ret
    code.label('Stop')
    code.emit(b'\x0f\x0b\xc3')                           # ud2; ret
    code.label('Overflow')
    code.emit(b'\xcd\x04\xc3')                           # int 4; ret
    code.label('FailFast')
    code.emit(b'\xcd\x29\xc3')                           # int 0x29; ret
    code.label('Vector')
    code.emit(b'\xc5\xfe\x6f\x0a\x8b\x01')               # vmovdqu ymm1, [rdx]; mov eax, [rcx]
    code.emit(b'\xc5\xfe\x7f\x4a\x20')                   # vmovdqu [rdx + 32], ymm1
    code.emit(b'\xc5\xf8\x77\xc3')                       # vzeroupper; ret
    code.label('Spin')
    code.emit(b'\xc7\x41\x04\x01\x00\x00\x00')           # mov dword [rcx + 4], 1
    code.emit(b'\xf3\x90\x8b\x01\x85\xc0\x74\xf8\xc3')   # pause; mov eax, [rcx]; test eax, eax; je pause; ret
    for label, target in (('SpecificHandler', 'ntdll.dll!__C_specific_handler'), ('Filter', 'TEST.dll!Filter'),
                          ('RelayFilter', 'TEST.dll!RelayFilter'), ('Finally', 'TEST.dll!Finally'), ('Handler', 'TEST.dll!Handler')):
        code.label(label)
        code.rip(b'\xff\x25', 'iat:' + target)            # jmp [rip + iat]: leaves without .pdata
    unwind_info = [
        {'begin': 'Guarded', 'end': 'GuardedEnd', 'prolog': 14, 'flags': 3, 'handler': 'SpecificHandler',
         'codes': [(1, 0, 3, []), (2, 0, 6, []), (3, 0, 7, []), (5, 0, 12, []), (9, 2, (0x38 - 8) // 8, []), (14, 8, 6, [0x20 // 16])],
         'scopes': [('GuardedTry', 'GuardedTryEnd', 'Filter', 'GuardedExcept')]},
        {'begin': 'Middle', 'end': 'MiddleEnd', 'prolog': 5, 'flags': 3, 'handler': 'SpecificHandler',
         'codes': [(1, 0, 3, []), (5, 2, (0x20 - 8) // 8, [])], 'scopes': [('MiddleTry', 'MiddleTryEnd', 'Finally', None)]},
        {'begin': 'Thrower', 'end': 'ThrowerEnd', 'prolog': 18,
         'codes': [(1, 0, 3, []), (2, 0, 6, []), (4, 0, 12, []), (8, 2, (0x40 - 8) // 8, []), (13, 4, 7, [0x38 // 8]), (18, 8, 6, [0x20 // 16])]},
        {'begin': 'Catcher', 'end': 'CatcherEnd', 'prolog': 5, 'flags': 3, 'handler': 'Handler',
         'codes': [(1, 0, 3, []), (5, 2, (0x20 - 8) // 8, [])]},
        {'begin': 'CatchBlock', 'end': 'CatchBlockEnd', 'prolog': 4, 'codes': [(4, 2, (0x28 - 8) // 8, [])]},
        {'begin': 'Nested', 'end': 'NestedEnd', 'prolog': 4, 'flags': 1, 'handler': 'NestedHandler', 'codes': [(4, 2, (0x28 - 8) // 8, [])]},
        {'begin': 'NestedHandler', 'end': 'NestedHandlerEnd', 'prolog': 5, 'codes': [(1, 0, 3, []), (5, 2, (0x20 - 8) // 8, [])]},
        {'begin': 'Relay', 'end': 'RelayEnd', 'prolog': 4, 'flags': 3, 'handler': 'SpecificHandler',
         'codes': [(4, 2, (0x28 - 8) // 8, [])], 'scopes': [('RelayTry', 'RelayTryEnd', 'RelayFilter', 'RelayExcept')]}]
    images['Y.dll'] = build('Y.dll', 0x10000000, code,
                            {'KERNEL32.dll': ['RaiseException'], 'ntdll.dll': ['__C_specific_handler'],
                             'TEST.dll': ['Note', 'Filter', 'RelayFilter', 'Finally', 'Handler']},
                            [(label, ('code', label)) for label in ('Guarded', 'GuardedTry', 'GuardedExcept', 'Middle', 'Thrower', 'ThrowerCall',
                                                                    'ThrowerRelease', 'ThrowerPops', 'ThrowerEnd', 'Catcher', 'CatchBlock',
                                                                    'Nested', 'Relay', 'Filter', 'Touch', 'Poke', 'Divide',
                                                                    'DivideFault', 'Stop', 'Overflow', 'FailFast', 'Vector',
                                                                    'Spin')], {},
                            pdata=unwind_info)

    for name, image in images.items():
        with open(os.path.join(output, name), 'wb') as file:
            file.write(image)


if __name__ == '__main__':
    main()
