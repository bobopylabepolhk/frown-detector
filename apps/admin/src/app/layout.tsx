import type { Metadata } from 'next';
import '@xyflow/react/dist/style.css';
import './globals.css';
import { AdminProvider } from '@/components/AdminContext';
import { AdminShell } from '@/components/AdminShell';

export const metadata: Metadata = {
  title: 'Frown Detector — Unified Agency & Client Admin',
  description:
    'Zero-PII 152-FZ compliant CPA antifraud control plane, visual Flow Builder DAG studio, ROI dashboard, and forensics inspector.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>
        <AdminProvider>
          <AdminShell>{children}</AdminShell>
        </AdminProvider>
      </body>
    </html>
  );
}
