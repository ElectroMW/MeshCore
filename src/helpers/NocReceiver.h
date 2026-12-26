#pragma once

#include <stddef.h>
#include <stdint.h>

namespace mesh {
namespace noc {

constexpr uint16_t ApplicationId = 0xFFB7;
constexpr size_t PublicKeySize = 32;
constexpr size_t SignatureSize = 64;
constexpr size_t HeaderSize = 7;
constexpr size_t MaxPayloadSize = 173;
constexpr size_t MaxGroupNameSize = 63;
constexpr size_t MaxPublishers = 4;
constexpr size_t MaxGroups = 4;
constexpr size_t MaxHandlers = 4;
constexpr uint32_t LeaseMillis = 3600000;

struct TargetBlock {
  uint8_t kind;
  const uint8_t* selector;
  size_t selectorSize;
  const uint8_t* rules;
  size_t rulesSize;
};

class Receiver;

class Part {
  friend class Receiver;
  const uint8_t* _blocks;
  size_t _size;
  const Receiver* _receiver;

  Part(const uint8_t* blocks, size_t size, const Receiver* receiver)
    : _blocks(blocks), _size(size), _receiver(receiver) {}

public:
  const uint8_t* publisher;
  uint32_t revision;
  uint8_t index;
  uint8_t total;
  uint8_t schema;
  uint8_t version;

  // Views are only valid within Handler::apply.
  bool nextTarget(size_t& offset, TargetBlock& block) const;
  // Call after validating the entire part and before changing policy.
  bool checkpoint() const;
};

class Handler {
public:
  virtual ~Handler() = default;
  virtual bool supports(uint8_t schema, uint8_t version) const = 0;
  virtual bool apply(const Part& part) = 0;
  virtual void publisherRemoved(const uint8_t* publisher) {}
};

enum class Result { Applied, Invalid, Untrusted, Unsupported, Replay, NoTarget, Rejected };
using VerifySignature = bool (*)(const uint8_t*, const uint8_t*, const uint8_t*, size_t);

using SaveRevision = bool (*)(void*, const uint8_t*, uint32_t);

class Receiver {
  friend class Part;
  struct Publisher {
    uint8_t key[PublicKeySize];
    uint32_t revision;
    uint16_t parts;
    uint8_t total;
  };

  Publisher _publishers[MaxPublishers] = {};
  char _groups[MaxGroups][MaxGroupNameSize + 1] = {};
  Handler* _handlers[MaxHandlers] = {};
  uint8_t _localKey[PublicKeySize] = {};
  size_t _publisherCount = 0;
  size_t _groupCount = 0;
  size_t _handlerCount = 0;
  VerifySignature _verify;
  SaveRevision _saveRevision;
  void* _saveContext;

  size_t publisherIndex(const uint8_t* key) const;
  bool matches(const TargetBlock& block) const;
  Handler* findHandler(uint8_t schema, uint8_t version) const;

public:
  explicit Receiver(VerifySignature verify, SaveRevision saveRevision = nullptr, void* saveContext = nullptr)
    : _verify(verify), _saveRevision(saveRevision), _saveContext(saveContext) {}
  void setLocalKey(const uint8_t* key);
  bool addPublisher(const uint8_t* key, uint32_t savedRevision = 0);
  bool removePublisher(const uint8_t* key);
  bool addGroup(const char* group);
  bool removeGroup(const char* group);
  bool addHandler(Handler& handler);

  size_t publisherCount() const { return _publisherCount; }
  const uint8_t* publisherKey(size_t index) const { return _publishers[index].key; }
  size_t groupCount() const { return _groupCount; }
  const char* groupName(size_t index) const { return _groups[index]; }
  size_t handlerCount() const { return _handlerCount; }
  bool supportsSchema(uint8_t schema, uint8_t version) const { return findHandler(schema, version) != nullptr; }

  // A caller that needs to authenticate transit may provide verifiedRevision.
  // Verification then also runs for valid packets outside the local target/schema.
  // It is set only for a fresh part: correctly signed, and not a replay of a
  // revision and part this receiver already holds. A replay gets 0.
  Result receive(const uint8_t* key, const uint8_t* payload, size_t size, uint32_t* verifiedRevision = nullptr);
  Result receiveGroupData(const uint8_t* key, const uint8_t* plaintext, size_t size,
                          uint32_t* verifiedRevision = nullptr);
};

}  // namespace noc
}  // namespace mesh
