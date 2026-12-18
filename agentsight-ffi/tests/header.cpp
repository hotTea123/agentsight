#include "agentsight.h"
#include <cstddef>
#include <type_traits>
static_assert(AGENTSIGHT_ABI_VERSION == 5);
static_assert(sizeof(AgentsightEvent) == 104);
static_assert(offsetof(AgentsightEvent, reserved) == 84);
static_assert(offsetof(AgentsightEvent, resource_id) == 88);
static_assert(offsetof(AgentsightEvent, resource_type) == 96);
static_assert(std::is_same_v<decltype(AgentsightEvent::resource_id), const char *>);
static_assert(std::is_same_v<decltype(AgentsightEvent::resource_type), const char *>);
static_assert(sizeof(AgentsightStats) == 192);
static_assert(offsetof(AgentsightEvent, trace_id) == 48);
static_assert(offsetof(AgentsightEvent, payload_json) == 72);
static_assert(std::is_same_v<decltype(&agentsight_start), int32_t (*)(AgentsightHandle *)>);
static_assert(std::is_same_v<decltype(&agentsight_set_config), int32_t (*)(AgentsightHandle *, const char *)>);
int main() { return agentsight_abi_version() == AGENTSIGHT_ABI_VERSION ? 0 : 1; }
