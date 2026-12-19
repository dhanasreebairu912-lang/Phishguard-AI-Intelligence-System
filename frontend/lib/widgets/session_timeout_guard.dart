import 'dart:async';

import 'package:flutter/material.dart';

/// Wraps authenticated Flutter routes and locks the UI automatically
/// after the configured inactivity window, clearing sensitive views.
class SessionTimeoutGuard extends StatefulWidget {
  final Duration timeout;
  final VoidCallback onSessionExpired;
  final Widget child;

  const SessionTimeoutGuard({
    super.key,
    required this.timeout,
    required this.onSessionExpired,
    required this.child,
  });

  @override
  State<SessionTimeoutGuard> createState() => _SessionTimeoutGuardState();
}

class _SessionTimeoutGuardState extends State<SessionTimeoutGuard> {
  Timer? _inactivityTimer;

  @override
  void initState() {
    super.initState();
    _resetTimer();
  }

  void _resetTimer() {
    _inactivityTimer?.cancel();
    _inactivityTimer = Timer(widget.timeout, () {
      if (mounted) {
        widget.onSessionExpired();
      }
    });
  }

  @override
  void dispose() {
    _inactivityTimer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => _resetTimer(),
      onPointerMove: (_) => _resetTimer(),
      onPointerHover: (_) => _resetTimer(),
      child: widget.child,
    );
  }
}
