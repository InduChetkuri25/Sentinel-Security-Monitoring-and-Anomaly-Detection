const shades = ['#4c86ec', '#e7ae3f', '#f17d4f', '#ce4163'];
const number = value => Number(value).toLocaleString();

export function timeline(points, anomaly = false) {
  if (!points.length || (anomaly && points.every(point => point.anomaly === null))) {
    return '<p class="empty">No data for this selection.</p>';
  }
  const width = 620, height = 172, left = 38, top = 14, bottom = 144;
  const max = anomaly ? 1 : Math.max(4, Math.ceil(Math.max(...points.map(p => p.events)) / 4) * 4);
  const x = index => left + (index / Math.max(points.length - 1, 1)) * (width - left - 32);
  const y = count => bottom - (count / max) * (bottom - top);
  const ticks = Array.from({length: 5}, (_, index) => {
    const value = max * index / 4;
    return `<line class="chart-grid" x1="${left}" y1="${y(value)}" x2="${width - 15}" y2="${y(value)}"/>
      <text x="${left - 7}" y="${y(value) + 4}" text-anchor="end">${anomaly ? value.toFixed(2) : value}</text>`;
  }).join('');
  const labels = points.map((point, i) => {
    if (i % Math.max(1, Math.ceil(points.length / 7))) return '';
    const time = point.time.length > 10 ? `${point.time.slice(11, 13)}:00` : point.time.slice(5).replace('-', '/');
    return `<text x="${x(i)}" y="166" text-anchor="middle">${time}</text>`;
  }).join('');
  const line = (field, color, fill = false) => {
    const parts = points.map((point, index) => point[field] == null ? null : [x(index), y(point[field])]).filter(Boolean);
    if (!parts.length) return '';
    const d = parts.map(([a,b], i) => `${i ? 'L' : 'M'}${a},${b}`).join(' ');
    const area = fill ? `<path d="${d} L${parts.at(-1)[0]},${bottom} L${parts[0][0]},${bottom} Z" fill="#e8efff"/>` : '';
    return `${area}<path d="${d}" fill="none" stroke="${color}" stroke-width="2.5" stroke-linejoin="round"/>${parts.map(([a,b]) => `<circle cx="${a}" cy="${b}" r="3" fill="${color}"/>`).join('')}`;
  };
  return `<svg class="chart" role="img" aria-label="${anomaly ? 'Maximum anomaly score over time' : 'Total and suspicious event counts over time'}" viewBox="0 0 ${width} ${height}">
    ${ticks}${labels}${anomaly ? line('anomaly', '#6847c3', true) : line('events', '#315fea', true) + line('suspicious', '#d68126')}
  </svg>${anomaly ? '' : '<div class="chart-legend"><span><i class="dot"></i> All events</span><span><i class="dot secondary"></i> Suspicious</span></div>'}`;
}

export function severityChart(values) {
  const entries = Object.entries(values);
  const total = entries.reduce((sum, [, count]) => sum + count, 0);
  let offset = 0;
  const rings = entries.map(([, count], index) => {
    const length = total ? count / total * 100 : 0;
    const arc = length ? `<circle cx="64" cy="64" r="49" pathLength="100" fill="none" stroke="${shades[index]}" stroke-width="14" stroke-dasharray="${length} ${100 - length}" stroke-dashoffset="${-offset}" transform="rotate(-90 64 64)"/>` : '';
    offset += length;
    return arc;
  }).join('');
  return `<div class="donut-area"><svg class="donut" viewBox="0 0 128 128" role="img" aria-label="Severity distribution">
    <circle cx="64" cy="64" r="49" fill="none" stroke="#edf1f8" stroke-width="14"/>${rings}
    <text x="64" y="64" text-anchor="middle" font-size="20" font-weight="750" fill="#182841">${number(total)}</text>
    <text x="64" y="81" text-anchor="middle" font-size="10" fill="#52637c">EVENTS</text></svg>
    <div class="severity-list">${entries.map(([key, count]) => `<div class="severity-line"><span class="severity-label ${key.toLowerCase()}"><i class="dot ${key.toLowerCase()}"></i>${key}</span><b>${number(count)}</b></div>`).join('')}</div></div>`;
}
