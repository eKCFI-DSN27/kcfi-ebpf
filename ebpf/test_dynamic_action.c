#include <assert.h>
#include "policy_dynamic.h"

int main(void)
{
	assert(dynamic_action(DYNAMIC_LEARN, 0) == 0);
	assert(dynamic_action(DYNAMIC_LEARN, 1) == 0);
	assert(dynamic_action(DYNAMIC_ENFORCE, 1) == 0);
	assert(dynamic_action(DYNAMIC_ENFORCE, 0) == 0);
	assert(dynamic_action(~0U, 0) == 0);
	assert(dynamic_action(DYNAMIC_OBSERVE, 0) == 0);
	assert(dynamic_action(DYNAMIC_OBSERVE, 1) == 0);
	return 0;
}
