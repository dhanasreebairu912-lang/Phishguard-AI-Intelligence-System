import { useEffect, useState } from 'react';
import { Copy, Download, Check } from 'lucide-react';
import type { BlueprintFile } from '../types/phishguard';

export function BlueprintView() {
  const [files, setFiles] = useState<BlueprintFile[]>([]);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [content, setContent] = useState<string>('');
  const [loadingList, setLoadingList] = useState(true);
  const [loadingFile, setLoadingFile] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    void (async () => {
      try {
        const res = await fetch('/api/blueprints');
        const list = (await res.json()) as BlueprintFile[];
        setFiles(list);
        if (list.length > 0) {
          setSelectedPath(list[0].path);
        }
      } finally {
        setLoadingList(false);
      }
    })();
  }, []);

  useEffect(() => {
    if (!selectedPath) return;
    setLoadingFile(true);
    setCopied(false);
    void (async () => {
      try {
        const res = await fetch(`/api/blueprints/file?path=${encodeURIComponent(selectedPath)}`);
        const data = (await res.json()) as { content?: string };
        setContent(data.content ?? '');
      } finally {
        setLoadingFile(false);
      }
    })();
  }, [selectedPath]);

  function handleCopy() {
    if (!content) return;
    void navigator.clipboard.writeText(content).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    });
  }

  function handleDownload() {
    if (!selectedPath || !content) return;
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = selectedPath.split('/').pop() || 'file.txt';
    a.click();
    URL.revokeObjectURL(url);
  }

  const activeMeta = files.find((f) => f.path === selectedPath);

  return (
    <div className="max-w-7xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Full-stack architecture bundle</h1>
        <p className="text-sm text-[#475569] dark:text-[#CBD5E1] mt-1 max-w-3xl">
          Inspect, copy, or download the companion deployment modules generated alongside this
          interactive console: PostgreSQL schema, importable n8n workflows, Docker Compose,
          isolated Python file processor, Dart Shelf backend, Flutter screens/TTS, and docs.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-4 bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
          {loadingList ? (
            <div className="p-4 text-xs text-[#64748B] dark:text-[#94A3B8]">Loading companion modules...</div>
          ) : (
            files.map((f) => (
              <button
                key={f.path}
                type="button"
                onClick={() => setSelectedPath(f.path)}
                className={`w-full text-left px-4 py-3 transition-colors cursor-pointer ${
                  selectedPath === f.path
                    ? 'bg-[#F1F5F9] dark:bg-[#172A46]'
                    : 'hover:bg-[#F8FAFC] dark:hover:bg-[#13223A]'
                }`}
              >
                <div className="text-[11px] font-medium text-[#64748B] dark:text-[#94A3B8]">
                  {f.category} · <span className="font-mono tabular-nums">{(f.size_bytes / 1024).toFixed(1)} KB</span>
                </div>
                <div className="text-xs font-mono font-medium text-[#0F172A] dark:text-[#F1F5F9] mt-0.5 break-all">
                  {f.path}
                </div>
              </button>
            ))
          )}
        </div>

        <div className="lg:col-span-8 bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#E2E8F0] dark:border-[#1E3352] flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-sm font-mono font-semibold text-[#0F172A] dark:text-[#F1F5F9] truncate">
                {selectedPath ?? 'Select a file'}
              </div>
              {activeMeta && (
                <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">{activeMeta.description}</div>
              )}
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleCopy}
                disabled={!content}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-[#CBD5E1] dark:border-[#284166] rounded bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] dark:bg-[#0B1626] cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
              <button
                type="button"
                onClick={handleDownload}
                disabled={!content}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-[#1E3A5F] rounded hover:bg-[#162D4A] cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Download
              </button>
            </div>
          </div>
          {loadingFile ? (
            <div className="p-6 text-xs text-[#64748B] dark:text-[#94A3B8]">Loading file contents...</div>
          ) : (
            <pre className="p-5 text-xs font-mono leading-relaxed text-[#0F172A] dark:text-[#F1F5F9] bg-[#F8FAFC] dark:bg-[#0B1626] overflow-x-auto max-h-[640px] overflow-y-auto whitespace-pre">
              {content}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
