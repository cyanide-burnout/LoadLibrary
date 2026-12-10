// loadlibrary-check: whether a DLL fits LoadLibrary, and why not
//
//   loadlibrary-check [--attach] <dll>
//
// The DLL is loaded by the real loader with the registered providers (Kernel32.c), so the verdict about loading is
// what a module would get. Unresolved imports are grouped: beyond the line (Wine), exceptions (Exception.c, an optional
// provider not linked here) or candidates for a provider.
// --attach also runs DllMain (AttachLibrary) in a child process and tells how it ended; the exit status is 1 when
// the DLL does not load or DllMain does not pass, 2 on wrong arguments, 0 otherwise.
// Needs lists the parts of the loader that the DLL and its dependencies call for, by what is in the images: imports
// bound to providers, imports that raise exceptions, reads of the TEB through gs:, static TLS, DllMain, scope tables
// of __try in the unwind data. Needed is what the images use; advised and optional are for the host to
// choose. Which unresolved imports the needed exports can actually reach is told by LibraryCheck.py, with the parts
// that they need

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>

#include "LoadLibrary.h"

#define READ16(pointer)  (*(const uint16_t*)(pointer))
#define READ32(pointer)  (*(const uint32_t*)(pointer))
#define READ64(pointer)  (*(const uint64_t*)(pointer))

#define IMAGE_DIRECTORY_ENTRY_IMPORT     1
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION  3
#define IMAGE_DIRECTORY_ENTRY_DELAY      13

#define IMAGE_SCN_MEM_EXECUTE  0x20000000
#define IMAGE_SCN_MEM_READ     0x40000000

#define UNW_FLAG_EHANDLER   1
#define UNW_FLAG_UHANDLER   2
#define UNW_FLAG_CHAININFO  4

#define FIELD_COUNT  16

#define CATEGORY_DYNAMIC_CRT  0
#define CATEGORY_SUBSYSTEM    1
#define CATEGORY_EXCEPTIONS   2
#define CATEGORY_FILES        3
#define CATEGORY_PROVIDER     4
#define CATEGORY_COUNT        5

static const char* CategoryNames[CATEGORY_COUNT] =
{
  "dynamic CRT (beyond the line: Wine)",
  "Windows subsystems (beyond the line: Wine)",
  "exceptions and unwinding (Loader/Exception.c provides them: link its object)",
  "files past stdio, consoles, registry (beyond the line: Wine, unless a few are worth a provider)",
  "missing in providers (can be added to Kernel32.c or a provider of its own)"
};

static const char* DynamicCRT[] = { "vcruntime", "msvcp", "msvcr", "ucrtbase", "api-ms-win-crt-", "concrt", NULL };
static const char* Subsystems[] = { "user32", "gdi32", "advapi32", "ole32", "oleaut32", "shell32", "ws2_32", "winmm", "comdlg32", "comctl32", "shlwapi", "crypt32", "bcrypt", "ntdll", NULL };
static const char* Exceptions[] = { "RaiseException", "RtlRaiseException", "RtlUnwind", "RtlUnwindEx", "RtlVirtualUnwind", "RtlLookupFunctionEntry", "RtlCaptureContext", "RtlRestoreContext", "RtlPcToFileHeader", "__C_specific_handler", NULL };
static const char* Files[] = { "CreateFile", "ReadFile", "WriteConsole", "GetConsole", "SetConsole", "SetFilePointer", "FlushFileBuffers", "CloseHandle", "FindFirstFile", "FindNextFile", "FindClose", "DeleteFile", "GetFileAttributes", "SetStdHandle", "Reg", "GetFileSize", "CreateDirectory", NULL };
static const char* Raisers[] = { "RaiseException", "RtlRaiseException", NULL };

// Fields of the TEB that PrepareLibraryThread() fills (see LoadLibrary.c), the slots of TlsAlloc() lie past them

struct Field
{
  uint32_t offset;
  const char* name;
};

static const struct Field Fields[] =
{
  { 0x08, "StackBase" }, { 0x10, "StackLimit" }, { 0x30, "Self" }, { 0x40, "ClientId.UniqueProcess" },
  { 0x48, "ClientId.UniqueThread" }, { 0x58, "ThreadLocalStoragePointer" }, { 0x60, "ProcessEnvironmentBlock" },
  { 0x68, "LastErrorValue" }, { 0, NULL }
};

// Opcodes with an operand of ModR/M that compilers use on the TEB: mov, cmp, test, xchg, arithmetic, inc, push

static const uint8_t Opcodes[] = { 0x01, 0x03, 0x09, 0x0b, 0x11, 0x13, 0x19, 0x1b, 0x21, 0x23, 0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b, 0x81, 0x83, 0x85, 0x87, 0x89, 0x8b, 0xc7, 0xf7, 0xff };

// What the image and its dependencies contain that calls for a part of the loader (see PrintLibraryNeeds)

struct Census
{
  int provided;                   // Imports bound to registered providers (Kernel32.c)
  char raiser[96];                // The first import that raises an exception, MODULE!name, empty when none
  int reads;                      // Reads of the TEB through gs: at an absolute offset
  uint32_t fields[FIELD_COUNT];   // Their distinct offsets
  int number;                     // Count of them in fields
  int threaded;                   // Images with static TLS
  int starting;                   // Images with DllMain or TLS callbacks
  int functions;                  // Functions with unwind data
  int excepting;                  // Functions with __except in their scope table
  int finalizing;                 // Functions with __finally only
};

struct Entry
{
  char module[64];
  char name[96];
  int category;
};

static struct Entry Entries[4096];
static int EntryCount = 0;

static char Messages[16384];
static size_t MessageLength = 0;
static int Direct = 0;

static void Report(int priority, const char* format, ...)
{
  va_list arguments;
  int length;

  if (Direct)
  {
    // In the child of --attach: an abort of a thunk must not lose its message
    va_start(arguments, format);
    vdprintf(STDERR_FILENO, format, arguments);
    va_end(arguments);
    return;
  }

  va_start(arguments, format);
  length = vsnprintf(Messages + MessageLength, sizeof(Messages) - MessageLength, format, arguments);
  va_end(arguments);

  if ((length > 0) &&
      (MessageLength + length < sizeof(Messages)))
    MessageLength += length;
}

static int StartsWith(const char* string, const char* const* prefixes)
{
  for (; *prefixes != NULL; prefixes ++)
    if (strncasecmp(string, *prefixes, strlen(*prefixes)) == 0)
      return 1;

  return 0;
}

static void CollectImport(const char* module, const char* name, void* context)
{
  struct Entry* entry;

  if (EntryCount >= (int)(sizeof(Entries) / sizeof(Entries[0])))
    return;

  entry = Entries + EntryCount ++;
  snprintf(entry->module, sizeof(entry->module), "%s", module);

  if ((uintptr_t)name < 0x10000)
    snprintf(entry->name, sizeof(entry->name), "#%u", (unsigned int)(uintptr_t)name);
  else
    snprintf(entry->name, sizeof(entry->name), "%s", name);

  // Exceptions of KERNEL32.dll and ntdll.dll before subsystems: Exception.c provides both
  if (StartsWith(entry->module, DynamicCRT))
    entry->category = CATEGORY_DYNAMIC_CRT;
  else if (StartsWith(entry->name, Exceptions))
    entry->category = CATEGORY_EXCEPTIONS;
  else if (StartsWith(entry->module, Subsystems))
    entry->category = CATEGORY_SUBSYSTEM;
  else if (StartsWith(entry->name, Files))
    entry->category = CATEGORY_FILES;
  else
    entry->category = CATEGORY_PROVIDER;
}

#define MODULE_COUNT  256

static void CollectModule(struct Module* image, struct Module** visited, int* count, int* skipped)
{
  for (int index = 0; index < *count; index ++)
    if (visited[index] == image)
      return;

  if (*count >= MODULE_COUNT)
  {
    (*skipped) ++;
    return;
  }

  visited[(*count) ++] = image;
  GetLibraryUnresolvedImports(image, CollectImport, NULL);

  for (size_t index = 0; index < image->number; index ++)
    CollectModule(image->dependencies[index], visited, count, skipped);
}

// Pointer to length bytes at an RVA of the mapped image (its headers are mapped too), NULL when they are out of it

static const uint8_t* GetImagePointer(struct Module* image, uint32_t address, uint32_t length)
{
  if ((address >= image->size) ||
      (length > (image->size - address)))
    return NULL;

  return image->base + address;
}

// IMAGE_NT_HEADERS64: Signature, FileHeader (NumberOfSections at 6, SizeOfOptionalHeader at 20), OptionalHeader
// (NumberOfRvaAndSizes at 108, DataDirectory at 112), the headers of sections follow it

static const uint8_t* GetImageSections(struct Module* image, int* count)
{
  const uint8_t* header = image->base + READ32(image->base + 0x3c);

  *count = READ16(header + 6);
  return header + 24 + READ16(header + 20);
}

static int GetImageDirectory(struct Module* image, uint32_t index, uint32_t* address, uint32_t* size)
{
  const uint8_t* optional = image->base + READ32(image->base + 0x3c) + 24;

  *address = 0;
  *size    = 0;

  if (index < READ32(optional + 108))
  {
    *address = READ32(optional + 112 + (8 * index));
    *size    = READ32(optional + 116 + (8 * index));
  }

  return (*size != 0) ? 0 : -1;
}

// Whether an RVA lies in a readable section of code (IMAGE_SECTION_HEADER: VirtualSize at 8, VirtualAddress at 12,
// Characteristics at 36)

static int CheckCodeAddress(struct Module* image, uint32_t address)
{
  const uint8_t* section;
  int count;

  for (section = GetImageSections(image, &count); count > 0; count --, section += 40)
  {
    if (((READ32(section + 36) & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)) == (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)) &&
        (address >= READ32(section + 12)) &&
        ((address - READ32(section + 12)) < READ32(section + 8)))
      return 1;
  }

  return 0;
}

// Imports of one table: bound to a registered provider when the slot holds its function (providers are looked up by
// name only, an import by ordinal has bit 63 set), raising by name

static void CountTableImports(struct Module* image, const char* module, uint32_t lookup, uint32_t table, struct Census* census)
{
  const struct LibraryImport* import;
  const uint8_t* entry;
  const uint8_t* slot;
  const char* name;
  uint64_t value;

  for (; ((entry = GetImagePointer(image, lookup, 8)) != NULL) &&
         ((slot  = GetImagePointer(image, table,  8)) != NULL) &&
         ((value = READ64(entry)) != 0);
       lookup += 8, table += 8)
  {
    if (((value >> 63) != 0) ||
        ((name = (const char*)GetImagePointer(image, (uint32_t)(value & 0x7fffffff) + 2, 1)) == NULL))
      continue;

    if (((import = FindLibraryImport(module, name)) != NULL) &&
        (import->function != NULL) &&
        (READ64(slot) == (uint64_t)import->function))
      census->provided ++;

    if ((census->raiser[0] == '\0') &&
        (StartsWith(name, Raisers) != 0))
      snprintf(census->raiser, sizeof(census->raiser), "%s!%s", module, name);
  }
}

static void CountImageImports(struct Module* image, struct Census* census)
{
  const uint8_t* descriptor;
  const char* module;
  uint32_t address;
  uint32_t size;

  // Regular imports: OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk

  if (GetImageDirectory(image, IMAGE_DIRECTORY_ENTRY_IMPORT, &address, &size) == 0)
  {
    for (; ((descriptor = GetImagePointer(image, address, 20)) != NULL) &&
           ((READ32(descriptor + 12) != 0) || (READ32(descriptor + 16) != 0));
         address += 20)
    {
      if ((module = (const char*)GetImagePointer(image, READ32(descriptor + 12), 1)) != NULL)
        CountTableImports(image, module, READ32(descriptor + 0) ? READ32(descriptor + 0) : READ32(descriptor + 16), READ32(descriptor + 16), census);
    }
  }

  // Delayed imports, the loader binds them at once: Attributes, DllName, ModuleHandle, IAT, INT

  if (GetImageDirectory(image, IMAGE_DIRECTORY_ENTRY_DELAY, &address, &size) == 0)
  {
    for (; ((descriptor = GetImagePointer(image, address, 32)) != NULL) &&
           (READ32(descriptor + 4) != 0);
         address += 32)
    {
      if ((module = (const char*)GetImagePointer(image, READ32(descriptor + 4), 1)) != NULL)
        CountTableImports(image, module, READ32(descriptor + 16), READ32(descriptor + 12), census);
    }
  }
}

// Reads of the TEB in code: the prefix gs:, an optional REX, an opcode with ModR/M of mod 00 and r/m 100 and SIB 0x25
// (an absolute disp32), an offset within the TEB. A scan of bytes, not a disassembly: on images of MSVC, MinGW and
// clang it finds the same instructions as objdump

static void ScanImageCode(struct Module* image, struct Census* census)
{
  const uint8_t* section;
  const uint8_t* code;
  uint32_t position;
  uint32_t length;
  uint32_t offset;
  uint32_t field;
  int count;
  int index;

  for (section = GetImageSections(image, &count); count > 0; count --, section += 40)
  {
    length = READ32(section + 8);

    if (((READ32(section + 36) & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)) != (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)) ||
        ((code = GetImagePointer(image, READ32(section + 12), length)) == NULL))
      continue;

    for (offset = 0; (offset + 9) <= length; offset ++)
    {
      if (code[offset] != 0x65)
        continue;

      position = offset + 1 + ((code[offset + 1] & 0xf0) == 0x40);

      if ((memchr(Opcodes, code[position], sizeof(Opcodes)) == NULL) ||
          ((code[position + 1] & 0xc7) != 0x04) ||
          (code[position + 2] != 0x25) ||
          ((field = READ32(code + position + 3)) >= 0x2000))
        continue;

      census->reads ++;

      index = 0;
      while ((index < census->number) &&
             (census->fields[index] != field))
        index ++;

      if ((index == census->number) &&
          (census->number < FIELD_COUNT))
        census->fields[census->number ++] = field;
    }
  }
}

// A scope table of __C_specific_handler in the data of a handler: Count, then Count records of BeginAddress,
// EndAddress, HandlerAddress (a filter, 1 for EXCEPTION_EXECUTE_HANDLER, or a __finally block) and JumpTarget (0 for
// __finally). Images of MSVC do not name the handler, so the table is told by its shape: the data of handlers of C++
// and of checks of /GS does not have it. Returns 1 with __except, 0 with __finally only, -1 when it is not a table

static int CheckScopeTable(struct Module* image, uint32_t address)
{
  const uint8_t* table;
  uint32_t count;
  uint32_t index;
  uint32_t begin;
  uint32_t end;
  uint32_t handler;
  uint32_t target;
  int result;

  if (((table = GetImagePointer(image, address, 4)) == NULL) ||
      ((count = READ32(table)) == 0) ||
      (count > 256) ||
      ((table = GetImagePointer(image, address + 4, 16 * count)) == NULL))
    return -1;

  result = 0;

  for (index = 0; index < count; index ++, table += 16)
  {
    begin   = READ32(table + 0);
    end     = READ32(table + 4);
    handler = READ32(table + 8);
    target  = READ32(table + 12);

    if ((begin >= end) ||
        (CheckCodeAddress(image, begin) == 0) ||
        (CheckCodeAddress(image, end - 1) == 0) ||
        ((handler != 1) && (CheckCodeAddress(image, handler) == 0)) ||
        ((target != 0) && (CheckCodeAddress(image, target) == 0)))
      return -1;

    result |= (target != 0);
  }

  return result;
}

// Functions of the unwind data (.pdata: BeginAddress, EndAddress, UnwindInfo; UNWIND_INFO: Version and Flags,
// SizeOfProlog, CountOfCodes, FrameRegister and its offset, the codes, then a handler and its data aligned to 4 bytes)
// A part of a function chained to its main part is not counted

static void ScanImageFunctions(struct Module* image, struct Census* census)
{
  const uint8_t* function;
  const uint8_t* information;
  uint32_t address;
  uint32_t size;
  uint32_t offset;
  uint32_t unwind;
  int result;
  int count;
  int flags;

  if (GetImageDirectory(image, IMAGE_DIRECTORY_ENTRY_EXCEPTION, &address, &size) < 0)
    return;

  for (offset = 0; (offset + 12) <= size; offset += 12)
  {
    if ((function = GetImagePointer(image, address + offset, 12)) == NULL)
      break;

    // An odd UnwindInfo points to another entry of .pdata
    unwind = READ32(function + 8);

    if (((unwind & 1) != 0) ||
        ((information = GetImagePointer(image, unwind, 4)) == NULL))
      continue;

    flags = information[0] >> 3;
    count = information[2];

    if ((flags & UNW_FLAG_CHAININFO) != 0)
      continue;

    census->functions ++;

    if ((flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) != 0)
    {
      result = CheckScopeTable(image, unwind + 4 + (2 * ((count + 1) & ~1)) + 4);
      census->excepting  += (result == 1);
      census->finalizing += (result == 0);
    }
  }
}

static void TakeLibraryCensus(struct Module** modules, int count, struct Census* census)
{
  memset(census, 0, sizeof(struct Census));

  for (int index = 0; index < count; index ++)
  {
    CountImageImports(modules[index], census);
    ScanImageCode(modules[index], census);
    ScanImageFunctions(modules[index], census);
    census->threaded += (modules[index]->slot >= 0);
    census->starting += ((modules[index]->entry != NULL) || (modules[index]->callbacks != NULL));
  }
}

static const char* GetFieldName(uint32_t offset)
{
  const struct Field* field;

  if ((offset >= LIBRARY_TEB_TLS_SLOTS) &&
      (offset < (LIBRARY_TEB_TLS_SLOTS + (8 * LIBRARY_TEB_TLS_SLOT_COUNT))))
    return "TlsSlots";

  for (field = Fields; field->name != NULL; field ++)
    if (field->offset == offset)
      return field->name;

  return NULL;
}

// The parts of the loader in the order a host takes them up, each with what calls for it

static void PrintLibraryNeeds(const struct Census* census, const int* totals)
{
  const char* name;
  int missing;
  int index;

  printf("Needs:        parts of the loader, by what the DLL and its dependencies contain\n");

  if (census->provided > 0)
    printf("  %-31s needed: %d imports are bound to it\n", "Kernel32.c", census->provided);
  else
    printf("  %-31s not needed: no import is bound to it\n", "Kernel32.c");

  if (census->starting > 0)
    printf("  %-31s advised: DllMain or TLS callbacks set up the CRT, skip only if the exports keep off it\n", "AttachLibrary()");
  else
    printf("  %-31s not needed: no DllMain and no TLS callbacks\n", "AttachLibrary()");

  if ((census->threaded > 0) ||
      (census->reads > 0))
  {
    printf("  %-31s needed:%s", "PrepareLibraryThread()", (census->threaded > 0) ? " static TLS" : "");

    if (census->reads > 0)
    {
      printf("%s reads of the TEB through gs: (", (census->threaded > 0) ? "," : "");

      for (index = 0; index < census->number; index ++)
      {
        if ((name = GetFieldName(census->fields[index])) != NULL)
          printf("%s%s", (index > 0) ? ", " : "", name);
        else
          printf("%s0x%x not filled", (index > 0) ? ", " : "", census->fields[index]);
      }

      printf(")");
    }

    printf("\n");
  }
  else
    printf("  %-31s not needed: no static TLS and no reads of the TEB through gs:\n", "PrepareLibraryThread()");

  printf("  %-31s optional: a known size and no stale data of the host on it\n", "PrepareLibraryStack()");

  if (census->raiser[0] != '\0')
    printf("  %-31s needed: %s raises exceptions, without Exception.c a raise aborts\n", "Exception.c", census->raiser);
  else if (totals[CATEGORY_EXCEPTIONS] > 0)
    printf("  %-31s not needed: nothing raises, %d of its imports (listed above) abort if called\n", "Exception.c", totals[CATEGORY_EXCEPTIONS]);
  else
    printf("  %-31s not needed: nothing raises and nothing imports it\n", "Exception.c");

  if (census->excepting > 0)
    printf("  %-31s optional, with Exception.c: faults reach __except of %d function%s only with it (a static CRT has its own)\n",
           "RegisterLibrarySignalHandler()", census->excepting, (census->excepting == 1) ? "" : "s");
  else
    printf("  %-31s optional, with Exception.c: faults as exceptions for a guard of the host (TryLibraryCall)\n", "RegisterLibrarySignalHandler()");

  if (census->functions > 0)
    printf("  %-31s optional: backtraces and unwinders of the host through %d functions of the DLL\n", "FrameBridge.c, SymbolBridge.c", census->functions);
  else
    printf("  %-31s optional: names of exports in backtraces (SymbolBridge.c), no unwind data for FrameBridge.c\n", "FrameBridge.c, SymbolBridge.c");

  if ((missing = (totals[CATEGORY_FILES] + totals[CATEGORY_PROVIDER])) > 0)
    printf("  %-31s maybe: %d import%s that nothing binds (listed above), a call aborts; see LibraryCheck.py\n",
           "a provider of its own", missing, (missing == 1) ? "" : "s");
}

// DllMain in a child: the exit code tells the result, aborts of thunks come through stderr.
// The pipe is read to the end, so a child that writes more than the buffer does not block; the rest is dropped

static int Attach(struct Module* image)
{
  char output[8192];
  char rest[4096];
  int pipes[2];
  pid_t process;
  ssize_t length;
  size_t dropped;
  size_t total;
  int status;

  fflush(stdout);

  if ((pipe(pipes) < 0) ||
      ((process = fork()) < 0))
  {
    printf("DllMain:      not checked, %s\n", strerror(errno));
    return -1;
  }

  if (process == 0)
  {
    dup2(pipes[1], STDERR_FILENO);
    Direct = 1;
    _exit((AttachLibrary(image) == 0) ? 0 : 2);
  }

  close(pipes[1]);
  total   = 0;
  dropped = 0;
  while ((total + 1 < sizeof(output)) && ((length = read(pipes[0], output + total, sizeof(output) - total - 1)) > 0))
    total += length;
  while ((length = read(pipes[0], rest, sizeof(rest))) > 0)
    dropped += length;
  output[total] = '\0';
  close(pipes[0]);

  if (waitpid(process, &status, 0) < 0)
  {
    printf("DllMain:      not checked, %s\n", strerror(errno));
    return -1;
  }

  if (WIFEXITED(status) && (WEXITSTATUS(status) == 0))
    printf("DllMain:      OK (TLS callbacks and DllMain with DLL_PROCESS_ATTACH passed)\n");
  else if (WIFEXITED(status))
    printf("DllMain:      returned FALSE\n");
  else
    printf("DllMain:      killed by signal %d (%s)\n", WTERMSIG(status), strsignal(WTERMSIG(status)));

  if (total > 0)
    printf("%s", output);
  if (dropped > 0)
    printf("              (%zu more bytes of output dropped)\n", dropped);

  return (WIFEXITED(status) && (WEXITSTATUS(status) == 0)) ? 0 : -1;
}

int main(int argc, char** argv)
{
  struct Module* image;
  struct Module* visited[256];
  struct Census census;
  const char* path;
  int attach;
  int result;
  int count;
  int skipped;
  int totals[CATEGORY_COUNT] = { 0 };

  attach = (argc > 2) && (strcmp(argv[1], "--attach") == 0);
  path   = argv[1 + attach];

  if ((argc < 2) ||
      (path == NULL))
  {
    fprintf(stderr, "usage: loadlibrary-check [--attach] <dll>\n");
    return 2;
  }

  printf("DLL:          %s\n", path);

  SetLibraryReport(Report);

  if ((image = LoadLibrary(path, NULL)) == NULL)
  {
    int error = GetLibraryLastError();

    printf("Load:         FAILED, %s\n", GetLibraryErrorText(error));
    if (MessageLength > 0)
      printf("%s", Messages);
    printf("Verdict:      does not fit%s\n", (error == LIBRARY_ERROR_ADDRESS_AWARE) ? ", use Wine" : "");
    return 1;
  }

  printf("Load:         OK at %p, %zu bytes\n", (void*)image->base, image->size);
  printf("DllMain:      %s\n", image->entry ? "present (AttachLibrary runs it with the startup of its CRT)" : "none");
  printf("Static TLS:   %s\n", (image->slot >= 0) ? "yes" : "no");

  if (MessageLength > 0)
    printf("%s", Messages);

  count   = 0;
  skipped = 0;
  CollectModule(image, visited, &count, &skipped);

  if (count > 1)
  {
    printf("Dependencies:");
    for (int index = 1; index < count; index ++)
      printf(" %s", visited[index]->name);
    if (skipped > 0)
      printf(" and %d more, not checked", skipped);
    printf("\n");
  }

  printf("Unresolved:   %d imports (they abort with their name when called)\n", EntryCount);

  for (int category = 0; category < CATEGORY_COUNT; category ++)
  {
    for (int index = 0; index < EntryCount; index ++)
    {
      if (Entries[index].category != category)
        continue;

      if (totals[category] ++ == 0)
        printf("  %s:\n", CategoryNames[category]);

      printf("    %s!%s\n", Entries[index].module, Entries[index].name);
    }
  }

  result = 0;
  if (attach &&
      (Attach(image) < 0))
    result = 1;

  // Beyond the line the parts of the loader are not enough, the verdict tells it
  if ((totals[CATEGORY_DYNAMIC_CRT] + totals[CATEGORY_SUBSYSTEM]) == 0)
  {
    TakeLibraryCensus(visited, count, &census);
    PrintLibraryNeeds(&census, totals);
  }

  if (result != 0)
    printf("Verdict:      loads, but DllMain does not pass (see above)\n");
  else if ((totals[CATEGORY_DYNAMIC_CRT] + totals[CATEGORY_SUBSYSTEM]) > 0)
    printf("Verdict:      beyond the line, use Wine (imports of the dynamic CRT or of Windows subsystems)\n");
  else if (EntryCount > 0)
    printf("Verdict:      loads; unresolved imports abort only when called. Check which ones the exports you need reach:\n"
           "              LibraryCheck.py %s <export>...\n", path);
  else
    printf("Verdict:      fits, every import is resolved\n");

  FreeLibrary(image);
  return result;
}
