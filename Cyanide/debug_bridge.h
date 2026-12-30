//
//  debug_bridge.h
//  AMstike
//
//  LAN debug bridge: a tiny line-oriented TCP server (default port 2323) that
//  exposes the session state (device/build, Terminus readiness, kernel base)
//  and narrow kernel read/write through the Terminus backend. Off by default;
//  enabled with the DebugBridgeEnabled default (Settings UI not required).
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Starts the bridge on `port` (0 = 2323) with `password` (default "amstike").
// Idempotent; the listener runs on a background queue.
void debug_bridge_start(uint16_t port, NSString * _Nullable password);

// Stops the listener and drops all client connections.
void debug_bridge_stop(void);

// Debug bridge status: "stopped", "listening (port=2323, clients=0)".
NSString *debug_bridge_status(void);

NS_ASSUME_NONNULL_END
