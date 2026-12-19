import 'package:flutter/material.dart';

/// Real-data PhishGuard dashboard displaying counts returned by the Dart backend.
/// Never invents placeholder metrics or marks NOT CONFIRMED as SAFE.
class DashboardScreen extends StatelessWidget {
  final int totalScans;
  final int confirmedScams;
  final int unverifiedReports;
  final int notConfirmedReports;
  final void Function(String category) onQuickScan;

  const DashboardScreen({
    super.key,
    required this.totalScans,
    required this.confirmedScams,
    required this.unverifiedReports,
    required this.notConfirmedReports,
    required this.onQuickScan,
  });

  @override
  Widget build(BuildContext context) {
    final metrics = [
      ('Total scans', totalScans.toString()),
      ('Confirmed scam', confirmedScams.toString()),
      ('Unverified report', unverifiedReports.toString()),
      ('Not confirmed', notConfirmedReports.toString()),
    ];

    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text(
          'Security overview',
          style: Theme.of(context).textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 4),
        const Text('Not confirmed never guarantees safety. Verify high-risk alerts through human review.'),
        const SizedBox(height: 20),
        GridView.builder(
          shrinkWrap: true,
          physics: const NeverScrollableScrollPhysics(),
          gridDelegate: const SliverGridDelegateWithFixedCrossAxisCount(
            crossAxisCount: 2,
            crossAxisSpacing: 12,
            mainAxisSpacing: 12,
            childAspectRatio: 1.8,
          ),
          itemCount: metrics.length,
          itemBuilder: (context, idx) => Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  Text(metrics[idx].$1, style: Theme.of(context).textTheme.bodySmall),
                  const SizedBox(height: 6),
                  Text(
                    metrics[idx].$2,
                    style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w700),
                  ),
                ],
              ),
            ),
          ),
        ),
        const SizedBox(height: 24),
        Text('Quick scan', style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w600)),
        const SizedBox(height: 10),
        Wrap(
          spacing: 10,
          runSpacing: 10,
          children: [
            OutlinedButton.icon(
              onPressed: () => onQuickScan('email'),
              icon: const Icon(Icons.mail_outline),
              label: const Text('Email'),
            ),
            OutlinedButton.icon(
              onPressed: () => onQuickScan('qr'),
              icon: const Icon(Icons.qr_code_scanner),
              label: const Text('QR Code'),
            ),
            OutlinedButton.icon(
              onPressed: () => onQuickScan('message'),
              icon: const Icon(Icons.chat_bubble_outline),
              label: const Text('Message'),
            ),
            OutlinedButton.icon(
              onPressed: () => onQuickScan('document'),
              icon: const Icon(Icons.description_outlined),
              label: const Text('Document'),
            ),
          ],
        ),
      ],
    );
  }
}
