'use strict';
// Module 3 FR-10.6: downloadable threat modeling report (PDF, pdfkit). Content: project, date, execution, method and
// severity formula, architecture diagram (boxes per trust boundary, arrows for flows) and component table, attack
// surface, threats grouped by STRIDE category and severity with mitigation, mapped controls and status.
const { CATEGORIES } = require('./stride');
const { CONTROLS } = require('./controls');
const { FORMULA } = require('./severity');

const COLORS = { CRITICAL: '#b91c1c', HIGH: '#c2410c', MEDIUM: '#a16207', LOW: '#1d4ed8' };
const STATUS_TEXT = { CONFIRMED: 'Confirmed by a scan finding', MITIGATED: 'Mitigated (mapped control ran, nothing found)', NOT_COVERED: 'Not covered by a pipeline stage (manual review)', PENDING: 'Pending (mapped controls have not run)' };
const text = v => String(v ?? '').replace(/[^\x20-\x7e\n]/g, c => ({ '→': '->', '–': '-', '—': '-', '’': "'", '“': '"', '”': '"', '×': 'x', '≥': '>=' }[c] || ' '));

function diagram(doc, model) {
  const comps = model?.components || [], flows = model?.flows || [];
  const cols = [['internet', 'Internet'], ['build', 'Build (CI)'], ['cluster', 'Cluster'], ['data', 'Data tier']].filter(([id]) => comps.some(c => c.boundary === id));
  if (!cols.length) return;
  const left = doc.page.margins.left, width = doc.page.width - left - doc.page.margins.right;
  const colW = width / cols.length, boxW = colW - 24, boxH = 30, gap = 12;
  const rows = Math.max(...cols.map(([id]) => comps.filter(c => c.boundary === id).length));
  const height = 28 + rows * (boxH + gap) + 10;
  if (doc.y + height > doc.page.height - 70) doc.addPage();
  const top = doc.y + 4, pos = new Map();
  cols.forEach(([id, label], i) => {
    const x = left + i * colW;
    doc.save().lineWidth(0.8).dash(3, { space: 3 }).strokeColor('#94a3b8').roundedRect(x + 4, top, colW - 8, height, 6).stroke().restore();
    doc.font('Helvetica-Bold').fontSize(8).fillColor('#475569').text(label.toUpperCase(), x + 10, top + 6, { width: colW - 20 });
    comps.filter(c => c.boundary === id).forEach((c, j) => {
      const bx = x + 12, by = top + 24 + j * (boxH + gap);
      pos.set(c.id, { x: bx, y: by, w: boxW, h: boxH });
      const fill = c.type === 'data_store' ? '#eef2ff' : c.type === 'external_entity' ? '#f1f5f9' : '#ecfeff';
      doc.save().lineWidth(c.public ? 1.6 : 0.8).strokeColor(c.public ? '#c2410c' : '#334155').fillColor(fill).roundedRect(bx, by, boxW, boxH, c.type === 'data_store' ? 2 : 6).fillAndStroke().restore();
      doc.font('Helvetica').fontSize(7).fillColor('#0f172a').text(text(c.name).slice(0, 60), bx + 4, by + 5, { width: boxW - 8, height: boxH - 6, ellipsis: true });
    });
  });
  for (const f of flows) {
    const a = pos.get(f.from), b = pos.get(f.to);
    if (!a || !b) continue;
    const [x1, y1, x2, y2] = a.x < b.x ? [a.x + a.w, a.y + a.h / 2, b.x, b.y + b.h / 2] : a.x > b.x ? [a.x, a.y + a.h / 2, b.x + b.w, b.y + b.h / 2] : [a.x + a.w / 2, a.y + a.h, b.x + b.w / 2, b.y];
    const color = f.crossesTrustBoundary ? '#c2410c' : '#64748b';
    doc.save().lineWidth(0.8).strokeColor(color).moveTo(x1, y1).lineTo(x2, y2).stroke();
    const ang = Math.atan2(y2 - y1, x2 - x1);
    doc.fillColor(color).polygon([x2, y2], [x2 - 6 * Math.cos(ang - 0.4), y2 - 6 * Math.sin(ang - 0.4)], [x2 - 6 * Math.cos(ang + 0.4), y2 - 6 * Math.sin(ang + 0.4)]).fill().restore();
  }
  doc.y = top + height + 6; doc.x = left;
  doc.font('Helvetica').fontSize(7).fillColor('#475569').text('Orange border: public entry point. Orange arrow: flow crossing a trust boundary. Rectangles: data stores; rounded: processes and external entities.', left, doc.y, { width });
}

function pdf({ project, latest, generatedAt = new Date().toISOString() }) {
  const PDFDocument = require('pdfkit');
  const m = latest.model, threats = latest.threats || [];
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: 'A4', margin: 48, bufferPages: true, info: { Title: `CloudSentinel threat model - ${text(project.name)}`, Author: 'CloudSentinel' } });
    const chunks = []; doc.on('data', c => chunks.push(c)); doc.on('error', reject); doc.on('end', () => resolve(Buffer.concat(chunks)));
    const W = doc.page.width - 96;
    const heading = (v, size = 14) => { if (doc.y > 720) doc.addPage(); doc.moveDown(0.6).font('Helvetica-Bold').fontSize(size).fillColor('#123652').text(text(v), 48, doc.y, { width: W }); doc.moveDown(0.25); };
    const line = (v, opts = {}) => { if (doc.y > 770) doc.addPage(); doc.font(opts.bold ? 'Helvetica-Bold' : 'Helvetica').fontSize(opts.size || 9.5).fillColor(opts.color || '#202d38').text(text(v), 48 + (opts.indent || 0), doc.y, { width: W - (opts.indent || 0), lineGap: 2 }); };

    doc.font('Helvetica-Bold').fontSize(22).fillColor('#123652').text('CloudSentinel');
    heading('Threat model and attack surface report', 16);
    line(`Project: ${project.name} (#${project.id})`);
    line(`Repository: ${String(project.repo_url || '').replace(/(https?:\/\/)[^/@\s]+@/, '$1')}`);
    line(`Model #${m.id}, created ${new Date(m.createdAt).toISOString()} (${m.trigger === 'pipeline' ? `pipeline execution #${m.executionId}` : 'on demand'})${m.summary?.commit ? `, commit ${m.summary.commit.slice(0, 12)}` : ''}`);
    line(`Statuses from pipeline execution: ${m.summary?.statusExecutionId ? `#${m.summary.statusExecutionId}` : 'none yet (statuses pending)'}`);
    line(`Generated (UTC): ${generatedAt}`);
    line(`Architecture: ${m.architecture}${m.summary?.partial ? ' (partial: only what could be detected is modeled)' : ''}`);

    heading('Summary');
    const s = m.summary || {};
    line(`${threats.length} threats. Severity: ${['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(k => `${k} ${s.bySeverity?.[k] || 0}`).join(', ')}.`);
    line(`STRIDE: ${Object.entries(CATEGORIES).map(([k, v]) => `${v} ${s.byStride?.[k] || 0}`).join(', ')}.`);
    line(`Status: ${['CONFIRMED', 'MITIGATED', 'NOT_COVERED', 'PENDING'].map(k => `${k.replace('_', ' ').toLowerCase()} ${s.byStatus?.[k] || 0}`).join(', ')}.`);
    for (const n of s.notes || []) line(`Note: ${n}`, { color: '#6b7280' });

    heading('Architecture');
    diagram(doc, m.model);
    doc.moveDown(0.5);
    for (const c of m.model?.components || []) line(`${c.name} | ${c.type.replace('_', ' ')} / ${c.kind.replace('_', ' ')} | ${c.boundary}${c.public ? ' | public' : ''}${c.port ? ` | port ${c.port}` : ''}${c.framework ? ` | ${c.stack}/${c.framework}` : c.stack ? ` | ${c.stack}` : ''} | evidence: ${(c.evidence || []).slice(0, 2).map(e => `${e.file}${e.line ? `:${e.line}` : ''}`).join(', ')}`, { size: 8.5 });
    doc.moveDown(0.3);
    line('Data flows', { bold: true });
    const byId = new Map((m.model?.components || []).map(c => [c.id, c.name]));
    for (const f of m.model?.flows || []) line(`${byId.get(f.from)} -> ${byId.get(f.to)} | ${f.protocol}${f.port ? `:${f.port}` : ''} | carries ${f.carries.join(', ')}${f.crossesTrustBoundary ? ' | crosses a trust boundary' : ''}`, { size: 8.5 });

    heading('Attack surface');
    for (const e of m.attackSurface?.entries || []) {
      line(`${e.name} (${e.category.replace('_', ' ')}, ${e.exposure})`, { bold: true, size: 9 });
      line(`${e.detail || ''} Evidence: ${(e.evidence || []).map(x => `${x.file}${x.line ? `:${x.line}` : ''}`).join(', ') || 'none'}`, { size: 8.5, indent: 10 });
      for (const r of (e.routes || []).slice(0, 25)) line(`${r.method} ${r.path} (${r.file}:${r.line})${r.auth ? ' [auth]' : ''}${r.upload ? ' [upload]' : ''}${r.admin ? ' [admin]' : ''}`, { size: 8, indent: 20 });
    }

    heading('Threats by STRIDE category and severity');
    for (const [k, name] of Object.entries(CATEGORIES)) {
      const list = threats.filter(t => t.stride[0] === k);
      if (!list.length) continue;
      heading(`${name} (${list.length})`, 12);
      for (const t of list) {
        if (doc.y > 690) doc.addPage();
        doc.font('Helvetica-Bold').fontSize(10).fillColor(COLORS[t.severity]).text(`${t.severity}  `, 48, doc.y, { continued: true }).fillColor('#0f172a').text(text(`${t.title} - ${t.componentName}`), { width: W });
        line(`${t.ruleId} | STRIDE ${t.stride.join(', ')} | ${t.severityExplanation}`, { size: 8, color: '#475569' });
        line(t.description, { size: 9 });
        line(`Impact: ${t.impact}`, { size: 9 });
        line('Mitigation:', { size: 9, bold: true });
        for (const step of t.mitigation) line(`- ${step}`, { size: 9, indent: 8 });
        line(`Controls: ${t.controlNames.join(', ') || 'none in the pipeline'} | Status: ${STATUS_TEXT[t.status] || t.status}`, { size: 9 });
        for (const f of (t.linkedFindings || []).slice(0, 5)) line(`Linked finding: ${f.source} ${f.identity} ${f.severity || ''} at ${f.location || ''}`, { size: 8.5, indent: 8 });
        line(`Evidence: ${t.evidence.map(e => `${e.file}${e.line ? `:${e.line}` : ''}${e.note ? ` (${e.note})` : ''}`).join('; ')}`, { size: 8.5 });
        line(`References: ${t.references.join(', ')}`, { size: 8.5 });
        doc.moveDown(0.4);
      }
    }

    heading('Method');
    line('STRIDE per element: external entities are analysed for Spoofing and Repudiation; processes for all six categories; data stores for Tampering, Repudiation, Information disclosure and Denial of service; data flows for Tampering, Information disclosure and Denial of service.');
    line('Each threat comes from a fixed rule (rule id above) whose condition matched repository files: manifests, Dockerfile, compose, Kubernetes and Terraform files and route definitions. No language model is used. Secret values are never read; only variable names and file locations.');
    line(`Severity: ${FORMULA}.`);
    line(`Pipeline controls: ${Object.values(CONTROLS).filter(c => c.pipeline).map(c => `${c.name} (${c.stage})`).join(', ')}. Platform controls without a pipeline check: ${Object.values(CONTROLS).filter(c => !c.pipeline).map(c => c.name).join(', ')}.`);
    line('Limitations: static analysis of repository files only (runtime configuration and cloud settings outside the repository are not seen); rule-based, so threats without a rule are not listed; Python and Node.js only. A missing threat is not proof of security.');

    const range = doc.bufferedPageRange();
    for (let i = range.start; i < range.start + range.count; i++) {
      doc.switchToPage(i); const bottom = doc.page.margins.bottom; doc.page.margins.bottom = 0;
      doc.font('Helvetica').fontSize(8).fillColor('#657786').text(`CloudSentinel | threat model | ${text(project.name)} | Page ${i + 1} of ${range.count}`, 48, doc.page.height - 30, { lineBreak: false });
      doc.page.margins.bottom = bottom;
    }
    doc.end();
  });
}

module.exports = { pdf };
