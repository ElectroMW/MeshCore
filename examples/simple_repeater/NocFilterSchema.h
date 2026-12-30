#pragma once

// NocFilterSchema.h: the NOC core (NocRules) joined to its host for the packet filter, as one
// handler. The core holds the rules; the adapter turns the fields the filter runs natively into
// its rules and hands them over through FilterRuleSource. The build has one host: Jason's filter
// (NocSchema1Adapter, jh1), or, where noc_schema2 is merged in, ours with Dale's filtering
// (NocSchema2Adapter, jh2).

#if __has_include("NocBbnAdapter.h")   // BBN Brew: Schema 2's host and the forwarding pause
#include "NocBbnAdapter.h"
typedef NocBbnAdapter NocFilterAdapter;
#define NOC_HOST_JH2 1
#elif __has_include("NocSchema2Adapter.h")
#include "NocSchema2Adapter.h"
typedef NocSchema2Adapter NocFilterAdapter;
#define NOC_HOST_JH2 1   // for tests whose expectations differ between the two hosts
#else
#include "NocSchema1Adapter.h"
typedef NocSchema1Adapter NocFilterAdapter;
#define NOC_HOST_JH2 0
#endif

class NocFilterSchema final : public NocRules {
public:
  explicit NocFilterSchema(FilterRules& filter) : _adapter(filter, *this) { attach(&_adapter); }
  void begin() { _adapter.begin(); }
  NocFilterAdapter& adapter() { return _adapter; }

private:
  NocFilterAdapter _adapter;
};
