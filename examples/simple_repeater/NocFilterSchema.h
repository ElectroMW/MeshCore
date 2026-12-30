#pragma once

// NocFilterSchema.h: the NOC core (NocRules) joined to its host for Jason's packet filter
// (NocSchema1Adapter), as one handler. The core holds the rules; the adapter turns the fields
// the filter runs natively into its rules and hands them over through FilterRuleSource.

#include "NocSchema1Adapter.h"

class NocFilterSchema final : public NocRules {
public:
  explicit NocFilterSchema(FilterRules& filter) : _adapter(filter, *this) { attach(&_adapter); }
  void begin() { _adapter.begin(); }
  NocSchema1Adapter& adapter() { return _adapter; }

private:
  NocSchema1Adapter _adapter;
};
