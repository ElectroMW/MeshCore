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
// With the clock check on, a part's revision (UTC Unix seconds) must lie in this
// window around the receiver's clock. Both limits are inclusive.
constexpr uint32_t MaxPartAgeSeconds = 2 * 60 * 60;
constexpr uint32_t MaxPartAheadSeconds = 10 * 60;
// A part this much older than the newest one heard from its publisher isn't current.
constexpr uint32_t MaxPartLagSeconds = 10 * 60;
// The newest one counts for this long, unless a newer one comes.
constexpr uint32_t NewestPartMillis = MaxPartAgeSeconds * 1000;
// The feed time floor (clock option C, card 10a-9), used only while the clock is unset and the
// check is on but not strict. A part's time is judged against the highest revision heard from
// its publisher since boot, in RAM only:
// - a part older than build time - MaxPartAgeSeconds, or older than the floor, is TooOld;
// - the floor rises by at most the uptime since its last rise + MaxPartAheadSeconds; a part
//   further ahead is TooNew and leaves the floor alone, but is kept as the publisher's candidate.
//   A later part above the floor whose revision is as far past the candidate's as the uptime
//   between them (within MaxPartAheadSeconds) is accepted, and the floor moves to it: two parts
//   that agree win over a floor stuck at an old recording. One part alone never moves it;
// - the floor, and a revision applied under it, are forgotten FeedFloorMillis after the last
//   rise, and as soon as the clock is set.
// Rules from such a part run at most ProvisionalLeaseSeconds and aren't renewed, and a part
// holding a let-through is refused whole (NocRules).
constexpr uint32_t FeedFloorMillis = MaxPartAgeSeconds * 1000;
constexpr uint32_t ProvisionalLeaseSeconds = 20 * 60;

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
  // Judged by the feed time floor, not the clock: see FeedFloorMillis.
  bool provisional = false;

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
  // The packet being received is a genuine part from a trusted publisher, whoever it is for:
  // not refused for its age, and of the revision held here or a newer one. A repeat of the
  // held revision counts, because the NOC sends its parts more than once.
  virtual void partIsCurrent() {}
};

enum class Result { Applied, Invalid, Untrusted, Unsupported, Replay, NoTarget, Rejected,
                    ClockUnset, TooOld, TooNew };
using VerifySignature = bool (*)(const uint8_t*, const uint8_t*, const uint8_t*, size_t);

using SaveRevision = bool (*)(void*, const uint8_t*, uint32_t);
using ReadClock = uint32_t (*)(void*);  // UTC Unix seconds
using ReadUptime = uint32_t (*)();      // milliseconds, may wrap

class Receiver {
  friend class Part;
  struct Publisher {
    uint8_t key[PublicKeySize];
    uint32_t revision;
    uint16_t parts;
    uint8_t total;
    bool provisional;       // revision was applied under the feed time floor
    uint32_t newest;        // the highest revision heard, for any node, applied or not
    uint32_t newestMillis;  // when it was heard
    uint32_t floor;         // the feed time floor, 0 for none
    uint32_t floorMillis;   // when it last rose
    uint32_t candidate;     // the last part refused as too new under the floor, 0 for none
    uint32_t candidateMillis;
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
  ReadClock _readClock = nullptr;
  void* _clockContext = nullptr;
  uint32_t _earliestTime = 0;
  bool _clockCheck = false;
  bool _feedFloor = false;
  ReadUptime _readUptime = nullptr;
  bool _current = false;

  size_t publisherIndex(const uint8_t* key) const;
  bool matches(const TargetBlock& block) const;
  bool noteRevision(Publisher& publisher, uint32_t revision);
  Handler* findHandler(uint8_t schema, uint8_t version) const;
  void forgetFloor(Publisher& publisher);
  Result floorAge(Publisher& publisher, uint32_t revision, uint32_t uptime);

public:
  explicit Receiver(VerifySignature verify, SaveRevision saveRevision = nullptr, void* saveContext = nullptr)
    : _verify(verify), _saveRevision(saveRevision), _saveContext(saveContext) {}
  void setLocalKey(const uint8_t* key);
  bool addPublisher(const uint8_t* key, uint32_t savedRevision = 0);
  bool removePublisher(const uint8_t* key);
  bool addGroup(const char* group);
  bool removeGroup(const char* group);
  bool addHandler(Handler& handler);

  // The clock counts as set once it reads earliest or later. With the check on,
  // parts apply only while the clock is set and their revision is in the window.
  void setClock(ReadClock clock, void* context, uint32_t earliest);
  // Turning the check on also forgets the held revisions: one taken while it was
  // off may be far in the future. Nothing else forgets them, whatever the clock does.
  void setClockCheck(bool on);
  // While the check is on and the clock unset, judge parts by the feed time floor instead of
  // refusing them all (ClockUnset). Off is `noc clockgate strict`. Changing it forgets the floors.
  void setFeedFloor(bool on);
  // The check is on, the clock unset, and parts are judged by the feed time floor. A receiver
  // with no clock at all stays strict.
  bool provisional() const { return _clockCheck && _feedFloor && _readClock && !clockIsSet(); }
  void setUptime(ReadUptime uptime) { _readUptime = uptime; }
  bool clockIsSet() const { return _readClock && _readClock(_clockContext) >= _earliestTime; }

  size_t publisherCount() const { return _publisherCount; }
  const uint8_t* publisherKey(size_t index) const { return _publishers[index].key; }
  size_t groupCount() const { return _groupCount; }
  const char* groupName(size_t index) const { return _groups[index]; }
  size_t handlerCount() const { return _handlerCount; }
  bool supportsSchema(uint8_t schema, uint8_t version) const { return findHandler(schema, version) != nullptr; }

  // A caller that needs to authenticate transit may provide verifiedRevision.
  // Verification then also runs for valid packets outside the local target/schema.
  // It is set only for a fresh part: correctly signed, not a replay of a revision
  // and part this receiver already holds, and not refused for its age. While the
  // clock is unset a part's age is unknown, so it still counts and can be relayed.
  Result receive(const uint8_t* key, const uint8_t* payload, size_t size, uint32_t* verifiedRevision = nullptr);
  Result receiveGroupData(const uint8_t* key, const uint8_t* plaintext, size_t size,
                          uint32_t* verifiedRevision = nullptr);

  // After a receive() with verifiedRevision: was it a genuine part from a trusted
  // publisher, not refused for its age, and no more than MaxPartLagSeconds behind the
  // newest one from that publisher? This works without a clock, and for parts that are
  // for other nodes. It shows a recording for what it is, once a newer part has been heard.
  //
  // A publisher whose clock was once far ahead must not make its later parts look old for
  // good. So a newest part from the future is forgotten as soon as this node's own clock
  // (with the check on) shows it to be one, and otherwise after NewestPartMillis.
  bool lastWasCurrent() const { return _current; }
};

}  // namespace noc
}  // namespace mesh
