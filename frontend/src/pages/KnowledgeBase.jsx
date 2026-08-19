import React, { useState, useEffect, useCallback } from 'react';
import {
  fetchKnowledgeDocuments,
  uploadKnowledgeDocument,
  deleteKnowledgeDocument,
  searchKnowledgeBase,
} from '../services/api';
import {
  BookOpen,
  Upload,
  Search,
  Trash2,
  RefreshCw,
  FileText,
  CheckCircle2,
  AlertTriangle,
  ExternalLink,
  Layers,
  Database,
  Sliders,
  Sparkles,
} from 'lucide-react';

export const KnowledgeBase = () => {
  // Documents State
  const [documents, setDocuments] = useState([]);
  const [loadingDocs, setLoadingDocs] = useState(false);

  // Filters
  const [sourceFilter, setSourceFilter] = useState('');
  const [typeFilter, setTypeFilter] = useState('');

  // Upload Form Modal
  const [showUploadModal, setShowUploadModal] = useState(false);
  const [uploadFile, setUploadFile] = useState(null);
  const [docTitle, setDocTitle] = useState('');
  const [sourceName, setSourceName] = useState('MITRE');
  const [docType, setDocType] = useState('mitre_attack');
  const [docVersion, setDocVersion] = useState('1.0');
  const [docDesc, setDocDesc] = useState('');
  const [sourceUrl, setSourceUrl] = useState('');
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState(null);

  // Search Debugger State
  const [searchQuery, setSearchQuery] = useState('');
  const [topK, setTopK] = useState(5);
  const [minSimilarity, setMinSimilarity] = useState(0.50);
  const [searchResults, setSearchResults] = useState([]);
  const [searching, setSearching] = useState(false);
  const [searched, setSearched] = useState(false);

  const loadDocuments = useCallback(async () => {
    setLoadingDocs(true);
    const params = {};
    if (sourceFilter) params.source_name = sourceFilter;
    if (typeFilter) params.document_type = typeFilter;

    const res = await fetchKnowledgeDocuments(params);
    if (res.success && res.data) {
      setDocuments(res.data);
    }
    setLoadingDocs(false);
  }, [sourceFilter, typeFilter]);

  useEffect(() => {
    loadDocuments();
  }, [loadDocuments]);

  // Upload Submit
  const handleUploadSubmit = async (e) => {
    e.preventDefault();
    if (!uploadFile) {
      setUploadError('Please select a document file (.txt, .md, .json, .pdf).');
      return;
    }

    setUploading(true);
    setUploadError(null);

    const formData = new FormData();
    formData.append('file', uploadFile);
    if (docTitle) formData.append('title', docTitle);
    formData.append('source_name', sourceName);
    formData.append('document_type', docType);
    if (docVersion) formData.append('version', docVersion);
    if (docDesc) formData.append('description', docDesc);
    if (sourceUrl) formData.append('source_url', sourceUrl);

    const res = await uploadKnowledgeDocument(formData);
    setUploading(false);

    if (res.success) {
      setShowUploadModal(false);
      setUploadFile(null);
      setDocTitle('');
      setDocDesc('');
      setSourceUrl('');
      loadDocuments();
    } else {
      setUploadError(res.error || 'Failed to ingest document.');
    }
  };

  // Delete Document
  const handleDeleteDoc = async (id) => {
    if (!window.confirm(`Are you sure you want to delete knowledge document #${id}?`)) return;
    await deleteKnowledgeDocument(id);
    loadDocuments();
  };

  // Vector Search Test
  const handleSearchSubmit = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;

    setSearching(true);
    setSearched(true);
    const res = await searchKnowledgeBase({
      query: searchQuery,
      top_k: topK,
      min_similarity: minSimilarity,
    });
    setSearching(false);

    if (res.success && res.data) {
      setSearchResults(res.data);
    } else {
      setSearchResults([]);
    }
  };

  const totalChunks = documents.reduce((acc, doc) => acc + (doc.chunks_count || 0), 0);

  return (
    <div className="space-y-8 font-sans">
      {/* Header Banner */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl flex items-center justify-between">
        <div>
          <div className="inline-flex items-center space-x-2 px-3 py-1 bg-cyan-500/10 border border-cyan-500/30 rounded-full text-cyan-400 text-xs mb-2">
            <BookOpen className="w-3.5 h-3.5" />
            <span>MODULE 9 — SECURITY KNOWLEDGE BASE & RAG PIPELINE</span>
          </div>
          <h1 className="text-2xl font-bold text-white">
            Security Knowledge Base Repository
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Trusted domain references (MITRE ATT&CK, NIST, OWASP, CIS) with vector similarity search and RAG grounding.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => setShowUploadModal(true)}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white font-bold text-xs rounded-xl shadow-lg transition-colors flex items-center space-x-2"
          >
            <Upload className="w-4 h-4" />
            <span>Upload Document</span>
          </button>
        </div>
      </div>

      {/* Metrics Bar */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
        <div className="p-4 bg-[#121824] border border-slate-800 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Total Knowledge Documents</span>
          <span className="text-xl font-bold text-slate-100">{documents.length}</span>
        </div>
        <div className="p-4 bg-[#121824] border border-slate-800 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Ingested Vector Chunks</span>
          <span className="text-xl font-bold text-cyan-400">{totalChunks}</span>
        </div>
        <div className="p-4 bg-[#121824] border border-slate-800 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Vector Embedding Dimension</span>
          <span className="text-xl font-bold text-purple-400">384 Dims</span>
        </div>
        <div className="p-4 bg-[#121824] border border-slate-800 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Supported File Formats</span>
          <span className="text-sm font-bold text-emerald-400">TXT, MD, JSON, PDF</span>
        </div>
      </div>

      {/* Interactive Vector Knowledge Base Search Debugger */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-4">
        <div className="flex items-center space-x-2 border-b border-slate-800 pb-3">
          <Search className="w-5 h-5 text-cyan-400" />
          <h2 className="text-base font-bold text-white uppercase tracking-wide">
            Vector Knowledge Base Search Tester
          </h2>
        </div>

        <form onSubmit={handleSearchSubmit} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">Search Query</label>
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="e.g. credential brute force valid accounts T1078"
                className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">Top K ({topK})</label>
              <input
                type="range"
                min="1"
                max="20"
                value={topK}
                onChange={(e) => setTopK(parseInt(e.target.value))}
                className="w-full mt-2"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">Min Similarity ({Math.round(minSimilarity * 100)}%)</label>
              <input
                type="range"
                min="0.0"
                max="1.0"
                step="0.05"
                value={minSimilarity}
                onChange={(e) => setMinSimilarity(parseFloat(e.target.value))}
                className="w-full mt-2"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={searching || !searchQuery.trim()}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-bold text-xs rounded-lg transition-colors flex items-center space-x-2"
          >
            <Search className={`w-3.5 h-3.5 ${searching ? 'animate-spin' : ''}`} />
            <span>Search Vector Store</span>
          </button>
        </form>

        {/* Search Results */}
        {searched && (
          <div className="space-y-3 pt-2">
            <h3 className="text-xs font-bold text-slate-300 uppercase">
              Retrieved Chunks ({searchResults.length})
            </h3>
            {searchResults.length === 0 ? (
              <div className="p-4 bg-[#0a0d14] border border-slate-800 rounded-lg text-xs text-slate-500 text-center">
                No chunks matched similarity threshold ({Math.round(minSimilarity * 100)}%). Try lowering min similarity or ingesting relevant documents.
              </div>
            ) : (
              searchResults.map((r, idx) => (
                <div key={idx} className="p-4 bg-[#0a0d14] border border-slate-800 rounded-lg space-y-2 text-xs">
                  <div className="flex items-center justify-between text-[11px]">
                    <div className="flex items-center space-x-2">
                      <span className="font-bold text-cyan-400">{r.document_title}</span>
                      <span className="px-2 py-0.5 bg-slate-800 text-slate-300 rounded uppercase">{r.source_name}</span>
                      <span className="text-slate-500">Page {r.page} | Section: {r.section}</span>
                    </div>
                    <span className="px-2.5 py-0.5 bg-emerald-500/20 border border-emerald-500/40 text-emerald-400 font-bold rounded">
                      Similarity: {Math.round(r.similarity * 100)}%
                    </span>
                  </div>
                  <p className="text-slate-300 text-xs leading-relaxed bg-slate-900/60 p-2.5 rounded border border-slate-800/80">
                    {r.content}
                  </p>
                </div>
              ))
            )}
          </div>
        )}
      </div>

      {/* Document Repository Table */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center space-x-2">
            <Database className="w-5 h-5 text-purple-400" />
            <h2 className="text-base font-bold text-white uppercase tracking-wide">
              Document Repository
            </h2>
          </div>

          <button
            onClick={() => loadDocuments()}
            disabled={loadingDocs}
            className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs flex items-center space-x-1"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingDocs ? 'animate-spin' : ''}`} />
          </button>
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">Title</th>
                <th className="p-3">Source Name</th>
                <th className="p-3">Type</th>
                <th className="p-3">Version</th>
                <th className="p-3">Chunks</th>
                <th className="p-3">Status</th>
                <th className="p-3">Created At</th>
                <th className="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {loadingDocs ? (
                <tr>
                  <td colSpan="8" className="p-8 text-center text-slate-500">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-cyan-400" />
                    Fetching knowledge documents...
                  </td>
                </tr>
              ) : documents.length === 0 ? (
                <tr>
                  <td colSpan="8" className="p-8 text-center text-slate-500">
                    No knowledge documents ingested yet. Click 'Upload Document' to add MITRE ATT&CK or NIST references.
                  </td>
                </tr>
              ) : (
                documents.map((doc) => (
                  <tr key={doc.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="p-3 font-bold text-slate-100">{doc.title}</td>
                    <td className="p-3">
                      <span className="px-2 py-0.5 bg-slate-800 text-slate-300 rounded font-bold uppercase">
                        {doc.source_name}
                      </span>
                    </td>
                    <td className="p-3 text-slate-400">{doc.document_type}</td>
                    <td className="p-3 text-slate-400">{doc.version || '1.0'}</td>
                    <td className="p-3 font-bold text-cyan-400">{doc.chunks_count || 0}</td>
                    <td className="p-3">
                      <span className="px-2 py-0.5 bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 rounded uppercase font-bold">
                        {doc.status}
                      </span>
                    </td>
                    <td className="p-3 text-slate-400 whitespace-nowrap">
                      {new Date(doc.created_at).toLocaleString()}
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={() => handleDeleteDoc(doc.id)}
                        className="p-1.5 bg-red-500/10 hover:bg-red-500/30 text-red-400 rounded transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Upload Document Modal */}
      {showUploadModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-lg w-full p-6 space-y-6 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-base font-bold text-white uppercase">Upload Knowledge Base Document</h3>
              <button onClick={() => setShowUploadModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <form onSubmit={handleUploadSubmit} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Select Document File (.txt, .md, .json, .pdf)</label>
                <input
                  type="file"
                  accept=".txt,.md,.json,.pdf"
                  onChange={(e) => setUploadFile(e.target.files[0])}
                  className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg p-2 text-slate-200 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Document Title</label>
                <input
                  type="text"
                  value={docTitle}
                  onChange={(e) => setDocTitle(e.target.value)}
                  placeholder="e.g. MITRE ATT&CK - Credential Access Guidance"
                  className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-slate-400 mb-1">Source Name</label>
                  <select
                    value={sourceName}
                    onChange={(e) => setSourceName(e.target.value)}
                    className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none"
                  >
                    <option value="MITRE">MITRE ATT&CK</option>
                    <option value="NIST">NIST Cybersecurity Framework</option>
                    <option value="OWASP">OWASP</option>
                    <option value="CIS">CIS Security Controls</option>
                    <option value="Vendor">Vendor Documentation</option>
                    <option value="Internal">Internal Reference</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-400 mb-1">Document Type</label>
                  <select
                    value={docType}
                    onChange={(e) => setDocType(e.target.value)}
                    className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none"
                  >
                    <option value="mitre_attack">MITRE ATT&CK</option>
                    <option value="nist">NIST Publication</option>
                    <option value="owasp">OWASP Documentation</option>
                    <option value="cis">CIS Benchmark</option>
                    <option value="internal_reference">Internal Reference</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Reference URL (Optional)</label>
                <input
                  type="url"
                  value={sourceUrl}
                  onChange={(e) => setSourceUrl(e.target.value)}
                  placeholder="https://attack.mitre.org/techniques/T1078/"
                  className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none"
                />
              </div>

              {uploadError && <div className="text-red-400 p-2 bg-red-500/10 rounded">{uploadError}</div>}

              <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowUploadModal(false)}
                  className="px-4 py-2 bg-slate-800 text-slate-300 rounded"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={uploading || !uploadFile}
                  className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white font-bold rounded"
                >
                  {uploading ? 'Ingesting...' : 'Ingest Document'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
