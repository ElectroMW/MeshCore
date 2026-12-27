// Files in memory. `full` makes every write fail, as on a full or worn-out chip.
#pragma once
#include <map>
#include <vector>
#include <string>
#include <cstdarg>
#include "Stream.h"
namespace fs {
struct File : public Stream {
  std::vector<uint8_t>* b=nullptr; size_t p=0; bool ok=false; const bool* full=nullptr;
  operator bool() const { return ok; }
  int available() override { return b? (int)(b->size()-p):0; }
  int read() override { return b&&p<b->size()? (*b)[p++]:-1; }
  int peek() override { return b&&p<b->size()? (*b)[p]:-1; }
  size_t read(uint8_t* d,size_t n){ if(!b||p>=b->size())return 0; n=std::min(n,b->size()-p); memcpy(d,b->data()+p,n);p+=n;return n;}
  using Print::write;
  size_t write(uint8_t c) override { if(full&&*full) return 0; b->push_back(c); return 1; }
  size_t write(const uint8_t* s,size_t n) override { if(full&&*full) return 0; b->insert(b->end(),s,s+n); return n; }
  size_t size() const { return b?b->size():0; }
  bool seek(uint32_t t){ if(t>size())return false; p=t; return true;}
  size_t position(){return p;}
  void flush() override {} void close(){}
};
struct FS {
  std::map<std::string,std::vector<uint8_t>> files; int writes=0; bool full=false;
  bool exists(const char*n){return files.count(n)>0;}
  bool remove(const char*n){writes++;return files.erase(n)>0;}
  bool mkdir(const char*){return true;}
  bool format(){files.clear();return true;}
  bool rename(const char*a,const char*c){auto i=files.find(a);if(i==files.end())return false;writes++;files[c]=i->second;files.erase(a);return true;}
  File open(const char*n,const char*m="r",bool=false){ File f; if(m[0]=='w'){writes++;files[n].clear();} else if(m[0]=='a'){writes++;files[n];} auto i=files.find(n); if(i!=files.end()){f.b=&i->second;f.ok=true;f.full=&full;} return f;}
};
}
using File=fs::File;
