#define _DEFAULT_SOURCE
#include <unistd.h>

int main(void)
{
	return syscall(451, 2);
}
