import crypto from 'crypto';
import path from 'path';
import AdmZip from 'adm-zip';
import mammoth from 'mammoth';
import { simpleParser } from 'mailparser';
import type { EmailHeadersParsed, FileMetadata } from '../../src/types/phishguard.ts';

const ALLOWED_EXTENSIONS = new Set([
  '.eml',
  '.msg',
  '.txt',
  '.pdf',
  '.docx',
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
]);

const MAX_EXTRACTED_BYTES = 25 * 1024 * 1024; // 25 MB
const MAX_ZIP_ENTRIES = 500;
const MAX_ZIP_RATIO = 100;

export function getMaxUploadBytes(): number {
  const configured = Number(process.env.MAX_UPLOAD_SIZE_BYTES);
  if (Number.isFinite(configured) && configured >= 1024 * 100 && configured <= 50 * 1024 * 1024) {
    return configured;
  }
  return 10 * 1024 * 1024; // Default 10 MB
}

function detectMagicType(buffer: Buffer): string {
  if (buffer.length >= 4 && buffer.subarray(0, 4).toString('ascii') === '%PDF') {
    return 'application/pdf';
  }
  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return 'image/png';
  }
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'image/jpeg';
  }
  if (
    buffer.length >= 12 &&
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }
  if (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03 && buffer[3] === 0x04) {
    return 'application/zip';
  }
  if (
    buffer.length >= 8 &&
    buffer[0] === 0xd0 &&
    buffer[1] === 0xcf &&
    buffer[2] === 0x11 &&
    buffer[3] === 0xe0
  ) {
    return 'application/vnd.ms-outlook';
  }
  // Check if mostly printable UTF-8 text (for .txt / .eml)
  const sample = buffer.subarray(0, Math.min(buffer.length, 4096));
  let suspiciousBinary = 0;
  for (let i = 0; i < sample.length; i += 1) {
    const b = sample[i];
    if (b === 0) suspiciousBinary += 1;
  }
  if (suspiciousBinary === 0) {
    return 'text/plain';
  }
  return 'application/octet-stream';
}

function inspectZipSafety(buffer: Buffer): void {
  const zip = new AdmZip(buffer);
  const entries = zip.getEntries();
  if (entries.length > MAX_ZIP_ENTRIES) {
    throw new Error(`Archive contains too many entries (${entries.length}); rejected as a precaution.`);
  }
  let totalUncompressed = 0;
  for (const entry of entries) {
    const name = entry.entryName;
    if (name.includes('..') || path.isAbsolute(name)) {
      throw new Error('Archive contains unsafe path traversal entries and was rejected.');
    }
    const size = entry.header.size;
    const compressedSize = Math.max(entry.header.compressedSize, 1);
    if (size / compressedSize > MAX_ZIP_RATIO && size > 1024 * 1024) {
      throw new Error('Archive compression ratio exceeds safe threshold (possible ZIP bomb).');
    }
    totalUncompressed += size;
    if (totalUncompressed > MAX_EXTRACTED_BYTES) {
      throw new Error('Uncompressed archive content exceeds the 25 MB safety limit.');
    }
  }
}

export interface ProcessedUploadResult {
  extractedText: string;
  headers?: Partial<EmailHeadersParsed>;
  metadata: FileMetadata;
  needsMultimodalOcr?: {
    mimeType: string;
    base64: string;
  };
}

/**
 * Validates file extension, MIME type, magic signature, and archive safety.
 * Extracts text directly where supported, or prepares safe base64 for server-side OCR.
 * Never executes uploaded files or writes them to public storage.
 */
export async function processUploadedFile(
  buffer: Buffer,
  originalName: string,
  declaredMime: string
): Promise<ProcessedUploadResult> {
  const maxBytes = getMaxUploadBytes();
  if (buffer.length === 0) {
    throw new Error('Uploaded file is empty.');
  }
  if (buffer.length > maxBytes) {
    throw new Error(`File exceeds maximum allowed upload size of ${Math.round(maxBytes / (1024 * 1024))} MB.`);
  }

  const safeBaseName = path.basename(originalName);
  const ext = path.extname(safeBaseName).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new Error(
      `Unsupported file extension "${ext || 'none'}". Allowed formats: EML, MSG, TXT, PDF, DOCX, PNG, JPG, JPEG, WEBP.`
    );
  }

  const magicType = detectMagicType(buffer);
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const warnings: string[] = [
    'Local ClamAV daemon is not attached in this preview runtime; file signature and structural checks were applied.',
  ];

  // Cross-check extension against magic bytes
  if (ext === '.pdf' && magicType !== 'application/pdf') {
    throw new Error(`File extension is .pdf, but file signature is ${magicType}. Rejected.`);
  }
  if (ext === '.png' && magicType !== 'image/png') {
    throw new Error(`File extension is .png, but file signature is ${magicType}. Rejected.`);
  }
  if ((ext === '.jpg' || ext === '.jpeg') && magicType !== 'image/jpeg') {
    throw new Error(`File extension is ${ext}, but file signature is ${magicType}. Rejected.`);
  }
  if (ext === '.webp' && magicType !== 'image/webp') {
    throw new Error(`File extension is .webp, but file signature is ${magicType}. Rejected.`);
  }
  if (ext === '.docx' && magicType !== 'application/zip') {
    throw new Error(`File extension is .docx, but file signature is ${magicType}. Rejected.`);
  }
  if (ext === '.msg' && magicType !== 'application/vnd.ms-outlook' && magicType !== 'text/plain') {
    throw new Error(`File extension is .msg, but file signature is ${magicType}. Rejected.`);
  }
  if ((ext === '.txt' || ext === '.eml') && magicType !== 'text/plain') {
    throw new Error(`File extension is ${ext}, but binary bytes were detected. Rejected.`);
  }

  let extractedText = '';
  let headers: Partial<EmailHeadersParsed> | undefined;
  let extractionMethod = 'plain_text';
  let needsMultimodalOcr: ProcessedUploadResult['needsMultimodalOcr'];

  if (ext === '.txt') {
    extractedText = buffer.toString('utf8').slice(0, 100000);
    extractionMethod = 'utf8_text';
  } else if (ext === '.eml') {
    extractionMethod = 'mailparser_eml';
    const parsed = await simpleParser(buffer);
    const authHeader = parsed.headers.get('authentication-results');
    const authString = typeof authHeader === 'string' ? authHeader : authHeader ? JSON.stringify(authHeader) : undefined;
    headers = {
      from: parsed.from?.text,
      reply_to: parsed.replyTo?.text,
      subject: parsed.subject,
      date: parsed.date?.toISOString(),
      authentication_results: authString,
    };
    const attachmentNames = parsed.attachments.map((a) => `${a.filename ?? 'unnamed'} (${a.contentType}, ${a.size} bytes)`);
    if (attachmentNames.length > 0) {
      warnings.push(`Email contains ${attachmentNames.length} attachment(s) listed for review (not executed): ${attachmentNames.join(', ')}`);
    }
    const textBody = parsed.text || (typeof parsed.html === 'string' ? parsed.html.replace(/<[^>]+>/g, ' ') : '');
    const headerBlock = [
      headers.from ? `From: ${headers.from}` : '',
      headers.reply_to ? `Reply-To: ${headers.reply_to}` : '',
      headers.subject ? `Subject: ${headers.subject}` : '',
      headers.date ? `Date: ${headers.date}` : '',
      authString ? `Authentication-Results: ${authString}` : '',
    ]
      .filter(Boolean)
      .join('\n');
    extractedText = `${headerBlock}\n\n${textBody}`.trim().slice(0, 100000);
  } else if (ext === '.msg') {
    extractionMethod = 'ole2_safe_string_extraction';
    warnings.push('For full MAPI .msg parsing in production, route through the Python file_processor microservice.');
    const asciiStrings = buffer.toString('latin1').match(/[\x20-\x7E]{6,}/g) ?? [];
    extractedText = asciiStrings.slice(0, 400).join('\n').slice(0, 50000);
  } else if (ext === '.docx') {
    extractionMethod = 'mammoth_docx';
    inspectZipSafety(buffer);
    const result = await mammoth.extractRawText({ buffer });
    extractedText = (result.value ?? '').slice(0, 100000);
    if (result.messages.length > 0) {
      warnings.push(`DOCX extraction noted ${result.messages.length} formatting message(s).`);
    }
  } else if (ext === '.pdf') {
    extractionMethod = 'multimodal_document_ocr';
    needsMultimodalOcr = {
      mimeType: 'application/pdf',
      base64: buffer.toString('base64'),
    };
  } else if (ext === '.png' || ext === '.jpg' || ext === '.jpeg' || ext === '.webp') {
    extractionMethod = 'multimodal_image_ocr';
    needsMultimodalOcr = {
      mimeType: magicType,
      base64: buffer.toString('base64'),
    };
  }

  return {
    extractedText,
    headers,
    needsMultimodalOcr,
    metadata: {
      original_name: safeBaseName,
      detected_extension: ext,
      declared_mime: declaredMime || 'unknown',
      magic_type: magicType,
      size_bytes: buffer.length,
      sha256,
      extraction_method: extractionMethod,
      malware_scan_status: 'UNAVAILABLE_IN_LOCAL_MODE',
      warnings,
      deleted_after_processing: true,
    },
  };
}
