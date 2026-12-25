/* The program or library that the test packers hide. It only prints a line. */
#include <windows.h>
#include <stdio.h>

#ifdef LIBRARY
__declspec(dllexport)
#define main greet
#endif
int main(void)
{
    char text[64];
    SYSTEMTIME now;

    GetSystemTime(&now);
    wsprintfA(text, "process %d", (int)(GetCurrentProcessId() != 0));
    printf("%s %d\n", text, now.wYear > 2000);
    return 3;
}
