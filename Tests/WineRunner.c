// runner.exe for WineOracle.c under Wine: TEST.dll (WineOracle.c built with mingw) does the work

#include <stdio.h>
#include <windows.h>

int main(int argc, char** argv)
{
  HMODULE module = LoadLibraryA("TEST.dll");
  int (*run)(int, char**);

  if ((module == NULL) || ((run = (int (*)(int, char**))GetProcAddress(module, "Run")) == NULL))
  {
    printf("no TEST.dll: %lu\n", GetLastError());
    return 2;
  }

  return run(argc, argv);
}
