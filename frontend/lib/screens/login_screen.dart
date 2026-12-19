import 'package:flutter/material.dart';

import '../services/auth_service.dart';

class LoginScreen extends StatefulWidget {
  final AuthService authService;
  final VoidCallback onAuthenticated;
  final VoidCallback onOpenRegister;

  const LoginScreen({
    super.key,
    required this.authService,
    required this.onAuthenticated,
    required this.onOpenRegister,
  });

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _formKey = GlobalKey<FormState>();
  final _emailCtrl = TextEditingController();
  final _passwordCtrl = TextEditingController();
  bool _obscurePassword = true;
  bool _enableBiometric = false;
  bool _loading = false;
  String? _statusMessage;
  BiometricCapability? _bioCap;

  @override
  void initState() {
    super.initState();
    widget.authService.checkBiometricCapability().then((cap) {
      if (mounted) setState(() => _bioCap = cap);
    });
  }

  @override
  void dispose() {
    _emailCtrl.dispose();
    _passwordCtrl.dispose();
    super.dispose();
  }

  Future<void> _submitPassword() async {
    if (!(_formKey.currentState?.validate() ?? false)) return;
    setState(() {
      _loading = true;
      _statusMessage = 'Verifying credentials (timeout 30s)...';
    });

    final result = await widget.authService.loginWithPassword(
      email: _emailCtrl.text,
      password: _passwordCtrl.text,
      enableBiometricConsent: _enableBiometric,
    );
    if (!mounted) return;
    setState(() {
      _loading = false;
      _statusMessage = result.success ? null : result.message;
    });
    if (result.success) widget.onAuthenticated();
  }

  Future<void> _unlockBiometric() async {
    setState(() {
      _loading = true;
      _statusMessage = 'Waiting for device biometric verification...';
    });
    final result = await widget.authService.unlockWithBiometrics();
    if (!mounted) return;
    setState(() {
      _loading = false;
      _statusMessage = result.success ? null : result.message;
    });
    if (result.success) widget.onAuthenticated();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 420),
            child: Card(
              child: Padding(
                padding: const EdgeInsets.all(28),
                child: Form(
                  key: _formKey,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Text(
                        'PhishGuard',
                        style: theme.textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        'Sign in to inspect suspicious messages, review evidence, and manage verified patterns.',
                        style: theme.textTheme.bodySmall,
                      ),
                      const SizedBox(height: 24),
                      TextFormField(
                        controller: _emailCtrl,
                        keyboardType: TextInputType.emailAddress,
                        decoration: const InputDecoration(labelText: 'Email address'),
                        validator: (v) => (v == null || !v.contains('@'))
                            ? 'Enter a valid email address.'
                            : null,
                      ),
                      const SizedBox(height: 16),
                      TextFormField(
                        controller: _passwordCtrl,
                        obscureText: _obscurePassword,
                        decoration: InputDecoration(
                          labelText: 'Password',
                          suffixIcon: IconButton(
                            onPressed: () => setState(() => _obscurePassword = !_obscurePassword),
                            icon: Icon(_obscurePassword ? Icons.visibility : Icons.visibility_off),
                          ),
                        ),
                        validator: (v) => (v == null || v.length < 8)
                            ? 'Password must be at least 8 characters.'
                            : null,
                      ),
                      const SizedBox(height: 12),
                      if (_bioCap?.enrolled ?? false)
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          value: _enableBiometric,
                          onChanged: (v) => setState(() => _enableBiometric = v ?? false),
                          title: const Text(
                            'Enable device fingerprint unlock after sign-in',
                            style: TextStyle(fontSize: 13),
                          ),
                          subtitle: const Text(
                            'Verified locally by your OS; fingerprints are never uploaded.',
                            style: TextStyle(fontSize: 11),
                          ),
                        ),
                      const SizedBox(height: 16),
                      FilledButton(
                        onPressed: _loading ? null : _submitPassword,
                        child: Text(_loading ? 'Verifying...' : 'Sign in'),
                      ),
                      const SizedBox(height: 10),
                      OutlinedButton.icon(
                        onPressed: _loading ? null : _unlockBiometric,
                        icon: const Icon(Icons.fingerprint),
                        label: const Text('Unlock with fingerprint'),
                      ),
                      if (_statusMessage != null) ...[
                        const SizedBox(height: 14),
                        Text(
                          _statusMessage!,
                          style: TextStyle(fontSize: 12, color: theme.colorScheme.error),
                        ),
                      ],
                      const SizedBox(height: 18),
                      TextButton(
                        onPressed: _loading ? null : widget.onOpenRegister,
                        child: const Text('Create an account'),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
