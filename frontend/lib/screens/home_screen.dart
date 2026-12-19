import 'package:flutter/material.dart';

/// PhishGuard Flutter Home Screen exposing the four primary input categories.
class HomeScreen extends StatelessWidget {
  final void Function(String category) onSelectCategory;

  const HomeScreen({super.key, required this.onSelectCategory});

  @override
  Widget build(BuildContext context) {
    final items = [
      (
        id: 'qr',
        title: 'Scan QR code',
        subtitle: 'Inspect camera scans or screenshots without opening links.',
        icon: Icons.qr_code_scanner,
      ),
      (
        id: 'email',
        title: 'Upload email',
        subtitle: 'Analyze EML, MSG, headers, sender identity, and links.',
        icon: Icons.mail_outline,
      ),
      (
        id: 'message',
        title: 'Analyze a message',
        subtitle: 'Paste SMS, WhatsApp, or chat messages for scam cues.',
        icon: Icons.chat_bubble_outline,
      ),
      (
        id: 'document',
        title: 'Upload document or image',
        subtitle: 'Extract text from PDF, DOCX, TXT, PNG, or JPG safely.',
        icon: Icons.description_outlined,
      ),
    ];

    return Scaffold(
      appBar: AppBar(title: const Text('PhishGuard')),
      body: ListView.separated(
        padding: const EdgeInsets.all(20),
        itemCount: items.length,
        separatorBuilder: (_, __) => const SizedBox(height: 12),
        itemBuilder: (context, index) {
          final item = items[index];
          return Card(
            elevation: 0,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(12),
              side: BorderSide(color: Theme.of(context).dividerColor),
            ),
            child: ListTile(
              contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
              leading: Icon(item.icon),
              title: Text(item.title, style: const TextStyle(fontWeight: FontWeight.w600)),
              subtitle: Text(item.subtitle),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => onSelectCategory(item.id),
            ),
          );
        },
      ),
    );
  }
}
