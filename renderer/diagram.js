// renderer/diagram.js — pure SVG flow diagram renderer.
// Exposes window.OAE_Diagram.render(svgEl, flow, opts).

(function (root) {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const NODE_W = 170;
  const NODE_H = 60;
  const HGAP = 60;
  const VPAD = 40;
  const HPAD = 30;
  const NODES_PER_ROW = 3;
  const ARROW_LABEL_FONT = 10;

  const PHASE_LABELS = {
    'authorize': 'Authorize',
    'token': 'Token Exchange',
    'callback': 'Callback',
    'redirect': 'Redirect',
    'token-response': 'Token Response',
    'postMessage': 'postMessage',
    'userinfo': 'UserInfo',
  };

  const PHASE_ACTORS = {
    'authorize':       'Browser → Auth Server',
    'token':           'Client → Token Endpoint',
    'callback':        'Browser ← Auth Server',
    'redirect':        '302 chain',
    'token-response':  'Token Endpoint → Client',
    'postMessage':     'Page → Other origin',
    'userinfo':        'Client → UserInfo',
  };

  function el(name, attrs, children) {
    const node = document.createElementNS(SVG_NS, name);
    if (attrs) for (const k in attrs) {
      if (attrs[k] != null) node.setAttribute(k, attrs[k]);
    }
    if (children) for (const c of children) {
      if (c) node.appendChild(c);
    }
    return node;
  }

  function text(content, attrs) {
    const t = el('text', attrs);
    t.textContent = content;
    return t;
  }

  function ellipsize(s, n) {
    if (s == null) return '';
    s = String(s);
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  }

  function safeHost(u) {
    try { return new URL(u).host; } catch (e) { return ''; }
  }

  // Group findings by step phase & overall severity
  function severityForStep(flow, step) {
    if (!flow || !step) return 'secure';
    const matched = flow.findings.filter(f => f && f.stepId === step.phase);
    let worst = 'info';
    for (const f of matched) {
      if (f.severity === 'critical' || f.severity === 'high') return 'vulnerable';
      if (f.severity === 'medium') worst = 'warning';
      if (f.severity === 'low' && worst !== 'warning') worst = 'warning';
    }
    if (worst === 'warning') return 'warning';
    return 'secure';
  }

  function clearChildren(svg) {
    while (svg.firstChild) svg.removeChild(svg.firstChild);
  }

  function defs(svg) {
    const d = el('defs');
    const marker = el('marker', {
      id: 'arrow',
      viewBox: '0 0 10 10',
      refX: '8', refY: '5',
      markerWidth: '8', markerHeight: '8',
      orient: 'auto-start-reverse',
    }, [
      el('path', { d: 'M0,0 L10,5 L0,10 z', fill: '#8b949e' }),
    ]);
    d.appendChild(marker);
    svg.appendChild(d);
  }

  function nodePosition(idx, totalCols) {
    const col = idx % totalCols;
    const row = Math.floor(idx / totalCols);
    const x = HPAD + col * (NODE_W + HGAP);
    const y = VPAD + row * (NODE_H + 60);
    return { x, y, col, row };
  }

  function render(svg, flow, opts) {
    opts = opts || {};
    clearChildren(svg);
    if (!flow) {
      svg.appendChild(text('No flow selected.', {
        x: 16, y: 28, fill: '#8b949e', 'font-family': 'var(--mono)', 'font-size': '12',
      }));
      return;
    }

    defs(svg);

    const steps = flow.steps || [];
    if (!steps.length) {
      svg.appendChild(text('Flow captured but no steps recorded yet.', {
        x: 16, y: 28, fill: '#8b949e', 'font-family': 'var(--mono)', 'font-size': '12',
      }));
      return;
    }

    const cols = NODES_PER_ROW;
    const rows = Math.ceil(steps.length / cols);
    const W = HPAD * 2 + cols * NODE_W + (cols - 1) * HGAP;
    const H = VPAD + rows * (NODE_H + 60) + 80; // extra room for timeline & last row arrows
    svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    svg.style.width = W + 'px';
    svg.style.height = H + 'px';

    // ---- timeline ticks ----
    const t0 = steps[0].t || flow.startTime || Date.now();
    const tEnd = steps[steps.length - 1].t || Date.now();
    const span = Math.max(1, tEnd - t0);

    // ---- nodes & arrows ----
    const positions = steps.map((s, i) => nodePosition(i, cols));

    // arrows first so they sit underneath
    for (let i = 1; i < steps.length; i++) {
      const a = positions[i - 1], b = positions[i];
      const arrowSev = severityForStep(flow, steps[i]);
      const arrowClass = 'diagram-arrow' +
        (arrowSev === 'vulnerable' ? ' vulnerable' :
         arrowSev === 'warning'    ? ' warning'    : '');

      let path;
      if (a.row === b.row) {
        // Straight horizontal arrow.
        const x1 = a.x + NODE_W;
        const y1 = a.y + NODE_H / 2;
        const x2 = b.x;
        const y2 = b.y + NODE_H / 2;
        path = 'M' + x1 + ',' + y1 + ' L' + x2 + ',' + y2;
      } else {
        // Curve down to next row.
        const x1 = a.x + NODE_W / 2;
        const y1 = a.y + NODE_H;
        const x2 = b.x + NODE_W / 2;
        const y2 = b.y;
        const my = (y1 + y2) / 2;
        path = 'M' + x1 + ',' + y1 +
               ' C' + x1 + ',' + my + ' ' + x2 + ',' + my + ' ' + x2 + ',' + y2;
      }

      svg.appendChild(el('path', {
        d: path, class: arrowClass, fill: 'none',
      }));

      // delta-time label on the arrow
      const dt = (steps[i].t || 0) - (steps[i - 1].t || 0);
      if (dt > 0) {
        const lx = (a.row === b.row)
          ? a.x + NODE_W + (HGAP / 2)
          : a.x + NODE_W / 2 + 6;
        const ly = (a.row === b.row)
          ? a.y + NODE_H / 2 - 6
          : a.y + NODE_H + 14;
        svg.appendChild(text('+' + formatMs(dt), {
          x: lx, y: ly, class: 'diagram-arrow-label',
          'text-anchor': a.row === b.row ? 'middle' : 'start',
        }));
      }
    }

    // nodes
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i];
      const pos = positions[i];
      const sev = severityForStep(flow, step);
      const klass = 'diagram-node sev-' + sev + (opts.selectedStepIndex === i ? ' selected' : '');
      const g = el('g', {
        class: klass,
        transform: 'translate(' + pos.x + ',' + pos.y + ')',
        'data-step': i,
      });

      g.appendChild(el('rect', {
        x: 0, y: 0, width: NODE_W, height: NODE_H, rx: 6, ry: 6,
      }));

      const phase = step.phase || 'unknown';
      g.appendChild(text((PHASE_LABELS[phase] || phase) + ' #' + (i + 1), {
        x: 10, y: 16, 'font-weight': '700', 'font-size': '11',
      }));
      g.appendChild(text(PHASE_ACTORS[phase] || '', {
        x: 10, y: 30, 'font-size': '10', fill: '#8b949e',
      }));
      g.appendChild(text(ellipsize(safeHost(step.url) || step.targetOrigin || '', 24), {
        x: 10, y: 46, 'font-size': '10',
      }));

      // Severity dot
      const dotColor = sev === 'vulnerable' ? '#f85149'
                     : sev === 'warning' ? '#d29922' : '#2ea043';
      g.appendChild(el('circle', {
        cx: NODE_W - 12, cy: 12, r: 4, fill: dotColor,
      }));

      // tooltip via <title>
      const titleEl = el('title');
      titleEl.textContent = (PHASE_LABELS[phase] || phase) + ' — ' + (step.url || step.targetOrigin || '');
      g.appendChild(titleEl);

      g.addEventListener('click', () => {
        if (typeof opts.onSelect === 'function') opts.onSelect(i, step);
      });

      svg.appendChild(g);
    }

    // ---- timeline strip at bottom ----
    const tlY = VPAD + rows * (NODE_H + 60) + 30;
    svg.appendChild(el('line', {
      x1: HPAD, y1: tlY, x2: W - HPAD, y2: tlY,
      stroke: '#30363d', 'stroke-width': '1',
    }));
    const ticks = Math.min(steps.length, 6);
    for (let i = 0; i < ticks; i++) {
      const ratio = ticks === 1 ? 0 : i / (ticks - 1);
      const tx = HPAD + ratio * (W - 2 * HPAD);
      const tStamp = t0 + ratio * span;
      svg.appendChild(el('line', {
        x1: tx, y1: tlY - 3, x2: tx, y2: tlY + 3,
        stroke: '#30363d', 'stroke-width': '1',
      }));
      svg.appendChild(text(formatMs(tStamp - t0) + (i === 0 ? ' (t0)' : ''), {
        x: tx, y: tlY + 16, class: 'diagram-timeline-tick', 'text-anchor': 'middle',
      }));
    }
  }

  function formatMs(ms) {
    if (ms < 1000) return Math.round(ms) + 'ms';
    if (ms < 60_000) return (ms / 1000).toFixed(2) + 's';
    return Math.round(ms / 1000) + 's';
  }

  root.OAE_Diagram = { render };
})(typeof window !== 'undefined' ? window : this);
