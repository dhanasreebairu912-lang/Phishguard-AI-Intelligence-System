import 'package:flutter/material.dart';

class RegisterScreen extends StatefulWidget {
  final VoidCallback onBackToLogin;

  const RegisterScreen({super.key, required this.onBackToLogin});

  @override
  State<RegisterScreen> createState() => _RegisterScreenState();
}

class _RegisterScreenState extends State<RegisterScreen> {
  final _formKey = GlobalKey<FormState>();
  final _nameCtrl = TextEditingController();
  final _emailCtrl = TextEditingController();
  final _mobileCtrl = TextEditingController();
  final _passwordCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  bool _consent = false;
  bool _obscure = true;

  double _strengthScore(String pw) {
    var score = 0.0;
    if (pw.length >= 10) score += 0.25;
    if (RegExp(r'[A-Z]').hasMatch(pw)) score += 0.2;
    if (RegExp(r'[a-z]').hasMatch(pw)) score += 0.2;
    if (RegExp(r'\d').hasMatch(pw)) score += 0.2;
    if (RegExp(r'[^A-Za-z0-9]').hasMatch(pw)) score += 0.15;
    return score.clamp(0.0, 1.0);
  }

  @override
  void dispose() {
    _nameCtrl.dispose();
    _emailCtrl.dispose();
    _mobileCtrl.dispose();
    _passwordCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final strength = _strengthScore(_passwordCtrl.text);
    return Scaffold(
      appBar: AppBar(title: const Text('Create account')),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460),
            child: Card(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Form(
                  key: _formKey,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      TextFormField(
                        controller: _nameCtrl,
                        decoration: const InputDecoration(labelText: 'Full name'),
                        validator: (v) => (v == null || v.trim().length < 2)
                            ? 'Enter your full name.'
                            : null,
                      ),
                      const SizedBox(height: 14),
                      TextFormField(
                        controller: _emailCtrl,
                        keyboardType: TextInputType.emailAddress,
                        decoration: const InputDecoration(labelText: 'Email address'),
                        validator: (v) => (v == null || !v.contains('@'))
                            ? 'Enter a valid email address.'
                            : null,
                      ),
                      const SizedBox(height: 14),
                      TextFormField(
                        controller: _mobileCtrl,
                        keyboardType: TextInputType.phone,
                        decoration: const InputDecoration(labelText: 'Mobile number'),
                      ),
                      const SizedBox(height: 14),
                      TextFormField(
                        controller: _passwordCtrl,
                        obscureText: _obscure,
                        onChanged: (_) => setState(() {}),
                        decoration: InputDecoration(
                          labelText: 'Password',
                          suffixIcon: IconButton(
                            onPressed: () => setState(() => _obscure = !_obscure),
                            icon: Icon(_obscure ? Icons.visibility : Icons.visibility_off),
                          ),
                        ),
                        validator: (v) => (v == null || _strengthScore(v) < 0.65)
                            ? 'Use at least 10 characters with mixed case, digits, and symbols.'
                            : null,
                      ),
                      const SizedBox(height: 8),
                      LinearProgressIndicator(value: strength),
                      const SizedBox(height: 14),
                      TextFormField(
                        controller: _confirmCtrl,
                        obscureText: _obscure,
                        decoration: const InputDecoration(labelText: 'Confirm password'),
                        validator: (v) => v != _passwordCtrl.text
                            ? 'Passwords do not match.'
                            : null,
                      ),
                      const SizedBox(height: 12),
                      CheckboxListTile(
                        contentPadding: EdgeInsets.zero,
                        value: _consent,
                        onChanged: (v) => setState(() => _consent = v ?? false),
                        title: const Text(
                          'I agree to the terms and privacy notice. Email verification is required before full activation.',
                          style: TextStyle(fontSize: 12),
                        ),
                      ),
                      const SizedBox(height: 16),
                      FilledButton(
                        onPressed: () {
                          if (!(_formKey.currentState?.validate() ?? false) || !_consent) {
                            return;
                          }
                          // Submit to Dart backend POST /api/auth/register
                          // Keep account unverified until backend confirms email token.
                        },
                        child: const Text('Submit registration'),
                      ),
                      const SizedBox(height: 8),
                      TextButton(
                        onPressed: widget.onBackToLogin,
                        child: const Text('Back to sign in'),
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
