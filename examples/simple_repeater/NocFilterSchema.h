#pragma once

// NocFilterSchema.h: the NOC core (NocRules) joined to its host for the packet filter, as one
// handler. The core holds the rules; the adapter turns the fields the filter runs natively into
// its rules and hands them over through FilterRuleSource. With Dale's filtering merged in, the
// host is NocSchema2Adapter.

#include "NocSchema1Adapter.h"
#ifdef FILTER_EXT_PEER
#include "NocSchema2Adapter.h"
typedef NocSchema2Adapter NocFilterAdapter;
#else
typedef NocSchema1Adapter NocFilterAdapter;
#endif

class NocFilterSchema final : public NocRules {
public:
  explicit NocFilterSchema(FilterRules& filter) : _adapter(filter, *this) { attach(&_adapter); }
  void begin() { _adapter.begin(); }
  NocFilterAdapter& adapter() { return _adapter; }

private:
  NocFilterAdapter _adapter;
};
