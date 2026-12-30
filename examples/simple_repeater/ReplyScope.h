// ReplyScope.h: the scope a flooded reply must go back on, for a feature that
// answers later than the moment the request arrived.
//
// Only while a packet is being handled does MyMesh know which region it came in
// on. A feature that replies later keeps what MyMesh::replyScopeForRecv() gave
// it then, and hands it to MyMesh::sendFloodReplyOn().
//
// By Jason Huebert, from his MeshCore fork.

#pragma once

#include <helpers/RoutingPolicy.h>
#include <stdint.h>
#include <string.h>

struct CliReplyScope {
  mesh::ReplyScope scope;
  uint8_t key[16];   // the request region's transport key, for REPLY_SCOPE_REQUEST only
};

// For a message that answers no request: the default region's scope, or
// unscoped when none is set.
inline CliReplyScope defaultReplyScope() {
  CliReplyScope s;
  memset(&s, 0, sizeof(s));
  s.scope = mesh::REPLY_SCOPE_DEFAULT;
  return s;
}

// `request_scope_known`: the request had a scope, and its region's key is known
// (`request_key`). `request_was_unscoped_flood`: it was flooded with none.
inline CliReplyScope makeReplyScope(bool request_scope_known, bool request_was_unscoped_flood,
                                    const uint8_t* request_key, bool default_scope_known) {
  CliReplyScope s;
  memset(&s, 0, sizeof(s));
  s.scope = mesh::chooseReplyScope(request_scope_known, request_was_unscoped_flood,
                                   default_scope_known);
  if (s.scope == mesh::REPLY_SCOPE_REQUEST && request_key) {
    memcpy(s.key, request_key, sizeof(s.key));
  }
  return s;
}
