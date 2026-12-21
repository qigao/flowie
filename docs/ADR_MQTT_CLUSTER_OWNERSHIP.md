# Flowie MQTT server/cluster ownership

## Status

Accepted.

## Decision

Cluster mode uses TurboRaft as the only durable authority for both replicated data and the Raft
log. Flowie does not open a TurboDB ORM repository, PostgreSQL fact store, Redis route store, or
FlowStore backend in server/cluster mode.

The server/cluster boundary is split as follows:

- `TurboRaft::Service` owns consensus, ordering, commit and application of log entries.
- `TurboRaft::WalStorage` owns the local Raft log, term/vote metadata and Raft snapshots.
- `TurboRaft::DataStream` and `TurboRaft::CNet` move bounded replicated payloads and Raft peer
  traffic. A payload becomes durable only after its descriptor is committed through Raft.
- `flowie_cluster_state_machine` applies committed owner and publish entries.
- `flowie_cluster_owner_directory` is a rebuildable in-memory projection. Its revision is the
  committed Raft log index; it is not an independent fact source.
- State-machine snapshot creation and restoration use the snapshot callbacks configured on the
  Raft store. Snapshot bytes are stored by TurboRaft together with the log boundary.

Standalone mode is separate. Its MQTT session, subscription, inflight, delivery, Will and retained
facts use `Orm::C` through `flowie_protocol_repository`. Standalone ORM state is never opened
or reused by server/cluster mode.

## Invariants

1. A server/cluster mutation is externally visible only after the corresponding Raft entry is committed
   and applied.
2. Cluster state has one durable source: TurboRaft log plus its state-machine snapshot.
3. In-memory owner and routing projections are derived only from committed entries or snapshot
   restoration.
4. Recovery restores the latest TurboRaft snapshot and replays the remaining committed log in
   order; it never reconciles against an ORM, PostgreSQL or Redis database.
5. Missing, corrupt or unsupported snapshot/log data fails startup. There is no fallback to
   standalone storage.
6. Cluster and standalone persistence bindings are mutually exclusive at the endpoint boundary.

## PUBLISH and subscriber delivery

The endpoint's local subscription index belongs to standalone managed sessions. Cluster
bindings require session management but delegate session authority to the external owner.
For a valid PUBLISH, `flowie_endpoint_core_send_message` returns `SALTS_ENOTSUP` synchronously
when a cluster binding is active or session management is disabled. This happens before send
budget reservation, local retained updates and target selection. Callers must propagate the
failure. A successful Raft publish commit alone gives no subscriber delivery guarantee.

An edge action carries an already encoded response to a specific connection.
`flowie_connection_cluster_action_apply` submits it as a wire reply. This path does not
select subscribers or charge the managed subscriber Receive Maximum window. An edge sequence
acknowledgement cannot stand in for PUBACK, PUBREC or PUBCOMP. Broadcasting raw edge actions
would bypass recipient-specific encoding and session accounting.

Cross-node fan-out remains out of scope for this binding. Enabling it would require all of
the following guarantees before changing the rejection above.

- Derive ordinary matches, shared group selection and retained state from committed facts.
  Fence stale session and socket generations on takeover, detach and owner changes.
- Keep packet IDs, expiry, offline queues and acknowledgement transitions with the session
  owner. Coordinate bounded admission with the live edge for negotiated packet size, Receive
  Maximum and send capacity. Report failures without routing through standalone storage.
- Verify selection, failover during each QoS handshake, reconnection and overload with real
  peers. Any rollout must preserve committed deliveries through drain and rollback.

This decision introduces no new wire action, storage format or deployment option.

### Broker implementation boundary

Keep the cluster adapter in [endpoint.c](../flowie/core/src/endpoint.c) for the
[C++17 broker migration](ADR_BROKER_CPP17.md). The adapter already submits typed commands to
the external owner and routes encoded replies by generation. Moving those calls into a C++
coordinator would add another callback and lifetime boundary while leaving all durable state
with TurboRaft. The standalone selector and retained store require local session authority.

Reconsider extraction only if coordination itself acquires state that needs a separate owner.
Any proposal must preserve command completion, detach ordering and generation checks, and run
the owner projection, state machine and Raft store tests in the cluster preset. This decision
leaves the cluster wire format, deployment and rollback procedure unchanged.

## Lifecycle

### TurboRaft 0.3.2 peer ownership

The runtime owns WalStorage and one `tr_raft_cnet_peer_t` for each remote voter. It borrows
the caller's CNet clients; every client and every runtime operation has the same fixed progress
owner. The host owns connection establishment, TLS identity verification, completed TurboRaft
handshake negotiation and CNet polling. After creation, the host obtains each peer observer
from the runtime and supplies it to CNet connect/accept. No second progress loop or networking
service is created inside Flowie.

The voter list is the topology authority. There must be exactly one configured peer for each
remote voter, no duplicate client, and at most `TR_RAFT_MAX_VOTERS - 1` remote peers. Each peer
has explicit TurboRaft queue item, group and byte limits. Successful enqueue copies into the
SDK's bounded queue; rejection leaves the caller's payload unchanged. Receive views are borrowed
only during the callback. The runtime routes every Raft, snapshot and data frame by its actual
destination and never silently broadcasts or discards an unknown destination.

Runtime drive advances peer queues and the Raft clock; the host separately polls its clients.
The SDK's `SALTS_EBUSY` step result is ordinary idle/in-flight progress, while routing, admission
and transport errors are returned. Stop seals runtime admission before closing peer adapters.
The host keeps polling clients until terminal callbacks, then destroys the runtime before
destroying the borrowed clients. Destroy returns `SALTS_EBUSY` with ownership retained while a
peer is still live. A stopped runtime is terminal; restart constructs a new generation.

This replaces the removed peer-service abstraction rather than rebuilding it inside Flowie.
An alternative owned client pool would duplicate host progress, TLS and shutdown authority.
The selected approach changes only internal cluster composition; MQTT API, commit authority
and stored data remain unchanged. Cluster nodes must upgrade together; there is no legacy
transport fallback. Rollback selects the previous complete SDK/runtime set and recreates the
generation after closing its CNet clients; it never reconciles two simultaneous runtimes.

Creation order is owner projection, state machine, TurboRaft runtime, then DataStream router.
Startup begins peer service before accepting server/cluster work. Shutdown stops endpoint admission,
stops the TurboRaft generation, closes WalStorage, and finally destroys projections. A failed
stop or close is reported and does not silently switch to standalone mode.

## Verification

The server/cluster test set covers SQLite log recovery, snapshot restore, committed owner projection,
state-machine dispatch, CNet peer transport, DataStream quorum transfer and generation lifecycle.
Standalone repository tests cover only the MQTT V2 ORM schema.
