#!/usr/bin/env python3
# Runs WineOracle.c on Linux and under Wine in every mode and compares the protocols line by line (see there)
#
#   WineOracle.py <directory with X.dll, Y.dll, TEST.dll, runner.exe, SEH.dll, MinGW.dll, MSVC.dll> <wine-oracle>
#
# The directory gets boundaries.txt (the instructions of X.dll and Y.dll by objdump) and the prefix of Wine when
# WINEPREFIX is not set. SEH.dll (clang), MinGW.dll (g++ of mingw-w64) and MSVC.dll (clang-cl, xwin) are optional:
# BUILT_MODES (set by make wine-oracle) lists the modes whose DLL this make built, the others are skipped even when an
# older DLL is in the directory (without it a mode runs when its DLL is there); REQUIRED_MODES lists the modes that
# must run, a skipped one fails; the verdict names the skipped ones. Two lines fail on either side, as both run the
# same DLLs: "ymm1 lost" (a fault continued loses the upper half of YMM1) and "missing <name>" (a DLL lacks an export it
# is built with, which ends its mode with status 3). Known differences are counted, not failed:
#   - __C_specific_handler of Wine gives the __except block 0 in RAX where the code of compilers expects the
#     exception code (RtlUnwindEx gets it as the value to return), so a result that is the code here is 0 there;
#   - a filter that continues a noncontinuable exception gets STATUS_NONCONTINUABLE_EXCEPTION, with the first one
#     as its inner record (ExceptionRecord) here and in Windows, with none under Wine;
#   - an exception of g++ that leaves MinGW.dll through destructors: libgcc unwinds again after each cleanup without a
#     target frame (an exit unwind), as its own phase 1 found no handler; here such an unwind ends at the guard after
#     all destructors (the line is required); under Wine, after the first one, the guard gets an access violation or
#     the process crashes (the line is not compared);
#   - an exception nothing handles aborts here (SIGABRT) and goes to the debugger of Wine: the protocol up to it is
#     compared, the rest is not.

import difflib
import os
import re
import subprocess
import sys

OBJDUMP = os.environ.get('OBJDUMP', 'x86_64-w64-mingw32-objdump')
WINE    = os.environ.get('WINE', 'wine')
TIMEOUT = 300

PROTOCOL = re.compile(r'^(== |    frame=|  (note|filter|relayfilter|finally|handler|guard|inner guard|result|toplevel|'
                      r'raise|unwind|escaped|top level|CatchCode|FilterCode|ContinueCode|TraceFinally|FilterOther|fault|'
                      r'ymm1|plain|longjump|header|data of the host|constructed|Catch|Rethrow|Replace|'
                      r'SkipMismatch|CatchInDestructor|CatchOutOfRange|EscapePlain|Escape|threads|cannot load|'
                      r'printed|PrintLine|UseFiles|SearchFiles|UseAnsiFiles|[XY]\+[0-9a-f]+ ))')
CODE     = re.compile(r'^(e0000[0-9a-f]{3}|c0000025|c0000005|c000001d|c0000094|c0000095)$')
RESULT   = re.compile(r'^(.*(?:result[ =]|CatchCode ))([0-9a-f]+)$')
ORDER    = re.compile(r'^(  TraceFinally \d+: .*) ([0-9]+)$')
CHAINED  = re.compile(r'^(  \S*filter code=c0000025 .*) chained=\S+$')
MISSING  = re.compile(r'^  missing (\S+)$')
EXIT_HERE  = '  Escape under a guard result=0 taken code=20474343 flags=0 params=1 trace 31 32'
EXIT_THERE = '  Escape under a guard '

# Exit status here and under Wine by mode, None when any. An exception nothing handles aborts here (SIGABRT); under
# Wine its debugger reports it and may let the process go on, so only as many lines as here are compared
MODES = [
    ('main',      0,  0),
    ('unhandled', -6, None),
    ('search',    -6, None),
    ('continue',  0,  0),
    ('escape',    0,  0),
    ('clang',     0,  0),
    ('mingw',     0,  None),
    ('msvc',      0,  0)
]


def boundaries(directory):
    lines = []
    for module in ('X', 'Y'):
        path = os.path.join(directory, module + '.dll')
        headers = subprocess.run([OBJDUMP, '-p', path], stdout=subprocess.PIPE, check=True).stdout.decode()
        base = int(re.search(r'^ImageBase\s+([0-9a-f]+)', headers, re.M).group(1), 16)
        code = subprocess.run([OBJDUMP, '-d', path], stdout=subprocess.PIPE, check=True).stdout.decode()
        for line in code.splitlines():
            found = re.match(r'\s*([0-9a-f]+):\t', line)
            if found:
                lines.append('%s %x\n' % (module, int(found.group(1), 16) - base))
    with open(os.path.join(directory, 'boundaries.txt'), 'w') as file:
        file.writelines(lines)
    return len(lines)


def run(command, directory, environment):
    try:
        process = subprocess.run(command, cwd=directory, env=environment, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return 'timeout', [], []
    output = process.stdout.decode(errors='replace').replace('\r', '').splitlines()
    return (process.returncode, [line for line in output if PROTOCOL.match(line)],
            [MISSING.match(line).group(1) for line in output if MISSING.match(line)])


# The optional modes: the DLL each one runs and what builds it

OPTIONAL = {
    'clang': ('SEH.dll',   'clang'),
    'mingw': ('MinGW.dll', 'g++ of mingw-w64'),
    'msvc':  ('MSVC.dll',  'clang-cl and XWIN'),
}


def known(here, there):
    # The code in RAX of an __except block: the code here, 0 under Wine
    first, second = RESULT.match(here), RESULT.match(there)
    if first and second and (first.group(1) == second.group(1)) and CODE.match(first.group(2)) and (second.group(2) == '0'):
        return True
    # TraceFinally: its __except block adds 1 when GetExceptionCode() is the code
    first, second = ORDER.match(here), ORDER.match(there)
    if first and second and (first.group(1) == second.group(1)) and (first.group(2) == '5') and (second.group(2) == '4'):
        return True
    # STATUS_NONCONTINUABLE_EXCEPTION without its inner record under Wine
    first = CHAINED.match(here)
    return bool(first and (first.group(1) == there))


def main():
    if len(sys.argv) != 3:
        sys.stderr.write('usage: WineOracle.py <directory> <wine-oracle>\n')
        return 2

    directory = os.path.abspath(sys.argv[1])
    binary    = os.path.abspath(sys.argv[2])

    environment = dict(os.environ)
    environment.setdefault('WINEPREFIX', os.path.join(directory, 'prefix'))
    environment.setdefault('WINEDEBUG', '-all')
    environment.setdefault('WINEDLLOVERRIDES', 'mscoree,mshtml=,winemenubuilder.exe=d')

    if not os.path.isdir(environment['WINEPREFIX']):
        subprocess.run([WINE, 'wineboot', '-i'], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    print('instructions of X.dll and Y.dll: %d' % boundaries(directory))

    built    = os.environ.get('BUILT_MODES')
    built    = None if (built is None) else built.split()
    required = os.environ.get('REQUIRED_MODES', '').split()
    skipped  = []
    failures = 0

    for mode in required:
        if mode not in OPTIONAL:
            print('REQUIRED_MODES: %s is not an optional mode (%s)' % (mode, ' '.join(OPTIONAL)))
            failures += 1

    for mode, status_here, status_there in MODES:
        if mode in OPTIONAL:
            name, toolchain = OPTIONAL[mode]
            if ((built is not None) and (mode not in built)) or not os.path.exists(os.path.join(directory, name)):
                note = ', required' if (mode in required) else ''
                print('%s: skipped, %s is not built (%s)%s' % (mode, name, toolchain, note))
                skipped.append(mode)
                failures += 1 if (mode in required) else 0
                continue

        result_here, here, missing_here    = run([binary, directory, mode], directory, environment)
        result_there, there, missing_there = run([WINE, 'runner.exe', '.', mode], directory, environment)

        for side, names, lines in (('here', missing_here, here), ('under Wine', missing_there, there)):
            for name in names:
                print('%s: %s is missing %s' % (mode, name, side))
            if '  ymm1 lost' in lines:
                print('%s: a fault continued loses the upper half of YMM1 %s' % (mode, side))
                failures += 1

        if mode in ('main', 'mingw', 'msvc'):
            if '== library stack: the same' not in here:
                print('%s: the protocol on a stack of the loader differs' % mode)
                failures += 1
            here = [line for line in here if not line.startswith('== library stack')]

        if mode in ('mingw', 'msvc'):
            # The type and what() a guard here copies of C++ exceptions of MSVC (none of g++), not under Wine
            if '== described: as thrown' not in here:
                print('%s: the guard describes exceptions not as thrown' % mode)
                sys.stdout.writelines(line + '\n' for line in here if line.startswith('== described'))
                failures += 1
            here = [line for line in here if not line.startswith('== described')]

        count = 0

        if mode == 'mingw':
            # The exit unwind of libgcc ends at the guard here, under Wine it is not compared
            if EXIT_HERE not in here:
                print('mingw: the exception of g++ through destructors does not end at the guard here')
                failures += 1
            here  = [line for line in here if line != EXIT_HERE]
            there = [line for line in there if not line.startswith(EXIT_THERE)]
            count += 1

        if status_there is None:
            there = there[:len(here)]

        if result_here != status_here:
            print('%s: exit status %s here, %s expected' % (mode, result_here, status_here))
            failures += 1

        if (status_there is not None) and (result_there != status_there):
            print('%s: exit status %s under Wine, %s expected' % (mode, result_there, status_there))
            failures += 1

        if len(here) != len(there):
            print('%s: %d lines here, %d under Wine' % (mode, len(here), len(there)))
            sys.stdout.writelines(line + '\n' for line in difflib.unified_diff(here, there, 'here', 'wine', lineterm='', n=2))
            failures += 1
            continue

        for line_here, line_there in zip(here, there):
            if line_here == line_there:
                continue
            if known(line_here, line_there):
                count += 1
                continue
            print('%s:\n  here: %s\n  wine: %s' % (mode, line_here, line_there))
            failures += 1

        print('%s: %d lines, %d known differences' % (mode, len(here), count))

    verdict = 'the same' if (failures == 0) else '%d failure%s' % (failures, '' if (failures == 1) else 's')
    print('wine-oracle: %s%s' % (verdict, ' (skipped: %s)' % ', '.join(skipped) if skipped else ''))
    return 1 if (failures > 0) else 0


if __name__ == '__main__':
    sys.exit(main())
