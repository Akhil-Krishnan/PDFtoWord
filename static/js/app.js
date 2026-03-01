/**
 * PDF to Word Converter — Frontend Logic
 *
 * Security measures:
 * - Client-side file validation (extension, MIME type, size, empty) before upload
 * - CSRF token sent via X-CSRFToken header on every request
 * - Server-returned download_token validated as 32-char hex before use in URL
 * - All DOM text set via textContent (never innerHTML) to prevent XSS
 * - File name sanitized for display only via createTextNode
 */
(() => {
    'use strict';

    // ── Constants ──────────────────────────────────────────────────────────
    const MAX_FILE_SIZE   = 10 * 1024 * 1024;   // 10 MB (mirrors server limit)
    const ALLOWED_EXT     = '.pdf';
    const ALLOWED_TYPE    = 'application/pdf';
    const TOKEN_PATTERN   = /^[a-f0-9]{32}$/;   // UUID4 hex

    // ── Read CSRF token from meta tag (injected by Flask template) ─────────
    const csrfMeta  = document.querySelector('meta[name="csrf-token"]');
    const CSRF_TOKEN = csrfMeta ? csrfMeta.content : '';

    // ── DOM References ─────────────────────────────────────────────────────
    const dropZone          = document.getElementById('drop-zone');
    const fileInput         = document.getElementById('file-input');
    const filePreview       = document.getElementById('file-preview');
    const fileNameEl        = document.getElementById('file-name');
    const fileSizeEl        = document.getElementById('file-size');
    const removeFileBtn     = document.getElementById('remove-file-btn');
    const convertBtn        = document.getElementById('convert-btn');

    const uploadSection     = document.getElementById('upload-section');
    const progressSection   = document.getElementById('progress-section');
    const progressLabel     = document.getElementById('progress-label');
    const progressFill      = document.getElementById('progress-fill');
    const progressTrack     = progressFill ? progressFill.parentElement : null;

    const downloadSection   = document.getElementById('download-section');
    const downloadLink      = document.getElementById('download-link');
    const convertAnotherBtn = document.getElementById('convert-another-btn');

    const errorBanner       = document.getElementById('error-banner');
    const errorMessage      = document.getElementById('error-message');
    const dismissErrorBtn   = document.getElementById('dismiss-error');

    // ── State ──────────────────────────────────────────────────────────────
    let selectedFile = null;

    // ── Validation ─────────────────────────────────────────────────────────
    /**
     * Validates a File object before upload.
     * @param {File} file
     * @returns {string|null} Error message or null if valid.
     */
    function validateFile(file) {
        if (!file) return 'No file selected.';

        // Extension check (case-insensitive)
        const ext = file.name.lastIndexOf('.') !== -1
            ? file.name.slice(file.name.lastIndexOf('.')).toLowerCase()
            : '';
        if (ext !== ALLOWED_EXT) {
            return 'Only PDF files (.pdf) are accepted.';
        }

        // MIME type check — browser-reported (server re-validates with libmagic)
        if (file.type && file.type !== ALLOWED_TYPE) {
            return 'The selected file does not appear to be a valid PDF.';
        }

        // Size check
        if (file.size > MAX_FILE_SIZE) {
            return `File is too large (${formatBytes(file.size)}). Maximum allowed size is 10 MB.`;
        }

        // Empty file check
        if (file.size === 0) {
            return 'The selected file is empty.';
        }

        return null; // valid
    }

    // ── File Selection Handler ─────────────────────────────────────────────
    function onFileSelected(file) {
        const err = validateFile(file);
        if (err) {
            showError(err);
            clearSelection();
            return;
        }

        hideError();
        selectedFile = file;

        // Display file info — textContent is XSS-safe
        fileNameEl.textContent = truncate(file.name, 50);
        fileSizeEl.textContent = formatBytes(file.size);
        filePreview.classList.remove('hidden');
        convertBtn.disabled = false;
    }

    function clearSelection() {
        selectedFile = null;
        fileInput.value = '';
        filePreview.classList.add('hidden');
        fileNameEl.textContent = '';
        fileSizeEl.textContent = '';
        convertBtn.disabled = true;
    }

    // ── Upload & Conversion ────────────────────────────────────────────────
    function uploadAndConvert() {
        if (!selectedFile) return;

        showState('progress');
        setProgress(0, 'Uploading...');

        const formData = new FormData();
        formData.append('pdf_file', selectedFile);

        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/convert', true);

        // CSRF protection: Flask-WTF validates this header
        if (CSRF_TOKEN) {
            xhr.setRequestHeader('X-CSRFToken', CSRF_TOKEN);
        }

        // Upload progress: 0 → 80%
        xhr.upload.addEventListener('progress', (e) => {
            if (e.lengthComputable) {
                const pct = Math.round((e.loaded / e.total) * 80);
                setProgress(pct, pct < 80 ? 'Uploading...' : 'Converting...');
            }
        });

        xhr.upload.addEventListener('load', () => {
            setProgress(85, 'Converting...');
        });

        xhr.addEventListener('load', () => {
            setProgress(100, 'Done!');

            if (xhr.status === 200) {
                handleConvertSuccess(xhr.responseText);
            } else {
                handleConvertError(xhr.status, xhr.responseText);
            }
        });

        xhr.addEventListener('error', () => {
            showError('Network error. Please check your connection and try again.');
            showState('upload');
        });

        xhr.addEventListener('abort', () => {
            showError('Upload was cancelled.');
            showState('upload');
        });

        xhr.send(formData);
    }

    function handleConvertSuccess(responseText) {
        try {
            const data = JSON.parse(responseText);

            if (data.status === 'success' && typeof data.download_token === 'string') {
                const token = data.download_token.toLowerCase();

                // Validate token is exactly a 32-char hex string (UUID4 hex)
                // before using it in a URL — prevents open redirect / injection
                if (!TOKEN_PATTERN.test(token)) {
                    showError('Server returned an invalid response. Please try again.');
                    showState('upload');
                    return;
                }

                // Safe to construct the download URL
                downloadLink.href = '/download/' + token;
                showState('download');
            } else {
                const msg = (data.message && typeof data.message === 'string')
                    ? data.message
                    : 'Conversion failed. Please try again.';
                showError(msg);
                showState('upload');
            }
        } catch {
            showError('Unexpected response from server. Please try again.');
            showState('upload');
        }
    }

    function handleConvertError(status, responseText) {
        let msg = 'An error occurred. Please try again.';

        try {
            const data = JSON.parse(responseText);
            if (data.message && typeof data.message === 'string') {
                msg = data.message;
            }
        } catch {
            // Use default message
        }

        // Map common HTTP status codes to friendly messages
        if (status === 413) msg = 'File is too large. Maximum allowed size is 10 MB.';
        if (status === 429) msg = 'Too many requests. Please wait a moment and try again.';
        if (status === 400 && !msg) msg = 'Invalid file. Please upload a valid PDF.';

        showError(msg);
        showState('upload');
    }

    // ── Drag and Drop ──────────────────────────────────────────────────────
    ['dragenter', 'dragover'].forEach((evt) => {
        dropZone.addEventListener(evt, (e) => {
            e.preventDefault();
            e.stopPropagation();
            dropZone.classList.add('drag-over');
        });
    });

    ['dragleave', 'drop'].forEach((evt) => {
        dropZone.addEventListener(evt, (e) => {
            e.preventDefault();
            e.stopPropagation();
            dropZone.classList.remove('drag-over');
        });
    });

    dropZone.addEventListener('drop', (e) => {
        const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (file) onFileSelected(file);
    });

    // Keyboard accessibility: activate drop zone with Enter or Space
    dropZone.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            fileInput.click();
        }
    });

    // ── Event Listeners ────────────────────────────────────────────────────
    fileInput.addEventListener('change', () => {
        if (fileInput.files && fileInput.files[0]) {
            onFileSelected(fileInput.files[0]);
        }
    });

    dropZone.addEventListener('click', (e) => {
        // Only trigger file browse when clicking the zone itself, not child buttons
        if (e.target === dropZone || e.target.closest('.drop-zone') === dropZone) {
            fileInput.click();
        }
    });

    convertBtn.addEventListener('click', (e) => {
        e.preventDefault();
        uploadAndConvert();
    });

    removeFileBtn.addEventListener('click', (e) => {
        e.stopPropagation(); // Don't trigger drop zone click
        clearSelection();
        hideError();
    });

    convertAnotherBtn.addEventListener('click', () => {
        clearSelection();
        hideError();
        downloadLink.href = '#';
        showState('upload');
    });

    dismissErrorBtn.addEventListener('click', hideError);

    // ── UI State Machine ───────────────────────────────────────────────────
    /**
     * Switch between the three app states: 'upload', 'progress', 'download'.
     * @param {'upload'|'progress'|'download'} state
     */
    function showState(state) {
        uploadSection.classList.toggle('hidden', state !== 'upload');
        progressSection.classList.toggle('hidden', state !== 'progress');
        downloadSection.classList.toggle('hidden', state !== 'download');

        // Reset error banner when leaving upload state
        if (state !== 'upload') hideError();
    }

    function setProgress(pct, label) {
        const safePercent = Math.min(100, Math.max(0, pct));
        progressFill.style.width = safePercent + '%';

        if (progressTrack) {
            progressTrack.setAttribute('aria-valuenow', safePercent);
        }

        if (label) {
            progressLabel.textContent = label; // textContent is XSS-safe
        }
    }

    // ── Error Display ──────────────────────────────────────────────────────
    function showError(msg) {
        errorMessage.textContent = msg; // textContent — no XSS risk
        errorBanner.classList.remove('hidden');
        errorBanner.focus && errorBanner.focus();
    }

    function hideError() {
        errorBanner.classList.add('hidden');
        errorMessage.textContent = '';
    }

    // ── Utility ────────────────────────────────────────────────────────────
    function formatBytes(bytes) {
        if (bytes < 1024) return bytes + ' B';
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
        return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
    }

    function truncate(str, max) {
        if (!str) return '';
        return str.length > max ? str.slice(0, max - 3) + '...' : str;
    }

})();
