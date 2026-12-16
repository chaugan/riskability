/*
 * Riskability chart -- ECharts visualisations for the Riskability app.
 *
 * One visualization module rather than one per chart type. The chart types are
 * a closed set with a documented column contract each, not an arbitrary option
 * blob, so this is not a generic "render whatever ECharts JSON you pass" panel
 * -- that would be a platform, and this app is a correlation engine with a
 * handful of views. Sharing one module means ECharts core and zrender are
 * bundled once instead of five times, which matters when the whole thing has
 * to fit in a .spl and cross an air gap.
 *
 * Imports are deliberately granular. Pulling in 'echarts' whole costs ~1MB;
 * core plus the five charts and the components actually used is a fraction of
 * that. Anything added here has to earn its bytes.
 */
import * as echarts from 'echarts/core';
import { TreemapChart, SankeyChart, HeatmapChart, BoxplotChart, BarChart,
         PieChart, LineChart, GraphChart, CustomChart,
         // The schedule dial plots its jobs as points on a polar grid.
         ScatterChart } from 'echarts/charts';
import {
    TooltipComponent,
    GridComponent,
    // The support timeline draws a dashed line at today and lets the reader
    // scroll to zoom the axis. Both are components, not chart types, and a
    // tree shaken build throws rather than ignoring a missing one.
    MarkLineComponent,
    DataZoomInsideComponent,
    // The schedule dial draws on a polar grid, and its centre text is a
    // graphic. Both are components: a tree shaken build without them throws
    // or silently drops the part that answers the question.
    PolarComponent,
    GraphicComponent,
    VisualMapComponent,
    TitleComponent,
    LegendComponent,
} from 'echarts/components';
import { CanvasRenderer, SVGRenderer } from 'echarts/renderers';

import SplunkVisualizationBase from 'api/SplunkVisualizationBase';
import vizUtils from 'api/SplunkVisualizationUtils';

echarts.use([
    TreemapChart, SankeyChart, HeatmapChart, BoxplotChart, BarChart, CustomChart,
    ScatterChart,
    PieChart, LineChart, GraphChart,
    TooltipComponent, GridComponent, VisualMapComponent, TitleComponent,
    LegendComponent, MarkLineComponent, DataZoomInsideComponent, PolarComponent,
    GraphicComponent,
    CanvasRenderer,
    // Print only: the stand-in for each chart is drawn as vector SVG.
    SVGRenderer,
]);

/*
 * One palette, matching riskability_admin.css.
 *
 * ECharts ships a 'dark' theme, but it is a different greyscale and looks
 * bolted onto a Splunk dark dashboard. Semantic colours (good/warn/bad) are
 * identical in both themes because they mean severity, not brightness -- only
 * the surface colours are derived from the page, so there is no second theme
 * file to keep in step.
 */
var DARK = {
    text: '#f2f4f6',
    muted: '#b1bbc4',
    axis: '#414952',
    tooltipBg: '#1a1d21',
};
var LIGHT = {
    text: '#24292e',
    muted: '#5c6773',
    axis: '#d5d8dc',
    tooltipBg: '#ffffff',
};
var SEMANTIC = {
    good: '#53a051',
    warn: '#f8be34',
    bad: '#dc4e41',
    info: '#708794',
};
// Cool -> hot. Used for every value ramp so a colour means the same thing on
// the matrix as it does on the treemap.
var RAMP = ['#2b3a4a', '#33566b', '#3f7d7a', '#6e9c4f', '#c9a227', '#dc4e41'];

/* Magnitude bands, on a fixed log10 scale rather than stretched across
 * whatever this fleet happens to hold.
 *
 * These builders used to colour by value/max, which makes the largest cell red
 * on every install: a fleet whose worst package holds three findings drew the
 * same picture as one holding nine thousand. On a treemap that is worse than
 * useless, because the tile's AREA already says how big it is, so the colour
 * was a second encoding of the number the reader could already see, and the
 * only thing it added was the alarm. It also moved under the reader: filtering
 * to one host dropped the max, and a blue tile turned red while nothing about
 * the risk had changed.
 *
 * Powers of ten are the one set of thresholds for a count that is not
 * arbitrary, and they are how people already talk about counts. A pale chart
 * now says something true: nothing here reaches three figures.
 *
 * This is the same rule epssBand follows, and for the reason stated there. */
var MAGNITUDE = [
    { max: 0, color: '#243040', label: 'none' },
    { max: 9, color: '#33566b', label: '1 to 9' },
    { max: 99, color: '#3f7d7a', label: '10 to 99' },
    { max: 999, color: '#6e9c4f', label: '100 to 999' },
    { max: 9999, color: '#c9a227', label: '1,000 to 9,999' },
    { max: Infinity, color: '#dc4e41', label: '10,000 or more' },
];

function magnitudeBand(v) {
    for (var i = 0; i < MAGNITUDE.length; i++) {
        if (v <= MAGNITUDE[i].max) { return MAGNITUDE[i]; }
    }
    return MAGNITUDE[MAGNITUDE.length - 1];
}

/* How a panel wants its values coloured. Absolute magnitude is the default
 * because an absolute scale is the house rule; a panel that has something
 * better to say with hue asks for it by name.
 *
 *   magnitude  fixed log10 bands (default)
 *   category   colour by identity, for a composition where area is the value
 *              and hue should say WHICH rather than repeat HOW MANY
 *   epss       colour by an exploitation probability in a third column, on
 *              FIRST's own absolute bands, so size says how many and hue says
 *              how likely
 */
function colorMode(config) {
    var m = String((config && config.colorScale) || 'magnitude').toLowerCase();
    return (m === 'category' || m === 'epss' || m === 'severity' ||
            m === 'neutral' || m === 'confidence') ? m : 'magnitude';
}

/* Evidence-strength palette for Confidence. Deliberately separate from severity
   reds so "high confidence" reads as strong package-record evidence rather than
   high vulnerability severity. */
var CONFIDENCE_COLOR = {
    high: '#4a9fd8',
    low: '#8f9aa6',
    informational: '#6d7a88',
};

/* The row cap Splunk applies to results handed to a visualization. A result
 * set that lands exactly on it has almost certainly been truncated, and a
 * truncated security chart is a wrong chart, not a smaller one. */
var ROW_CAP = 10000;

/* Print support.
 *
 * Splunk switches a dark dashboard to a light page under @media print, but a
 * canvas is a picture: the axis labels and legend text ECharts drew in the
 * dark palette stay near-white and vanish against the printed page, and the
 * canvas keeps the width it had on screen, so a chart drawn for a 1600px
 * viewport is clipped on an A4 sheet. Both were observed in a print-to-PDF of
 * Fleet overview before this existed.
 *
 * So every live chart re-renders in the LIGHT palette and resizes when the
 * browser announces a print, and goes back afterwards. beforeprint/afterprint
 * cover a person pressing Ctrl+P or a script calling window.print();
 * matchMedia('print') covers engines that emulate print media without firing
 * the events, which is what headless renderers do.
 */
var printMode = false;
var liveCharts = [];

function theme() {
    if (printMode) { return LIGHT; }
    var mode;
    try {
        mode = vizUtils.getCurrentTheme && vizUtils.getCurrentTheme();
    } catch (e) {
        mode = 'dark';
    }
    return mode === 'light' ? LIGHT : DARK;
}

/* Re-render is not enough on its own. ECharts paints on the next animation
 * frame, and a browser takes its print snapshot synchronously once the
 * beforeprint handlers return, so a canvas re-themed here could still be
 * captured with the dark frame it had a moment ago. getDataURL() forces a
 * synchronous render, so each chart is swapped for a PNG of itself drawn in
 * the light palette at print resolution, and the canvas is hidden until the
 * print ends. The image is sized to the panel, so it also follows the narrower
 * printed column instead of keeping the on-screen width.
 */
function setPrintMode(on) {
    if (printMode === on) { return; }
    printMode = on;
    for (var i = 0; i < liveCharts.length; i++) {
        var inst = liveCharts[i];
        try {
            if (on) { inst._printSnapshot(); } else { inst._printRestore(); }
        } catch (e) { /* one panel failing to re-theme must not stop the others */ }
    }
}

if (typeof window !== 'undefined' && !window.__riskabilityPrintHooked) {
    window.__riskabilityPrintHooked = true;
    window.addEventListener('beforeprint', function () { setPrintMode(true); });
    window.addEventListener('afterprint', function () { setPrintMode(false); });
    if (window.matchMedia) {
        var mq = window.matchMedia('print');
        var onChange = function (e) { setPrintMode(!!e.matches); };
        if (mq.addEventListener) { mq.addEventListener('change', onChange); }
        else if (mq.addListener) { mq.addListener(onChange); }
    }
}

function shorten(s, n) {
    s = String(s === null || s === undefined ? '' : s);
    return s.length > n ? s.slice(0, n - 1) + '\u2026' : s;
}

function escapeHtml(s) {
    return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
}

/*
 * Splunk hands back every value as a string, including numbers. Charts that
 * silently coerce produce a plausible picture from nonsense, so a value that
 * is not a number is treated as absent rather than as zero -- zero is a real
 * measurement here and must not be manufactured.
 */
function num(v) {
    if (v === null || v === undefined || v === '') { return null; }
    var n = Number(v);
    return isFinite(n) ? n : null;
}

/*
 * Column contracts.
 *
 * Each chart type declares the columns it needs, by position, and the panel's
 * SPL is expected to produce them in that order. Positional rather than
 * by-name because the SPL already renames fields for human-readable headers,
 * and a viz that breaks when someone improves a column label is a viz nobody
 * will maintain.
 */
/* Which of a click's identifying values map to which contract column.
 * A drilldown that reports "category" is useless to a dashboard; one that
 * reports "technique_name" can set a token. */
var CLICK_FIELDS = {
    metric: ['value'],
    treemap: ['label'],
    donut: ['label'],
    bar: ['label'],
    timeline: ['label'],
    schedule: ['label'],
    stackedbar: ['category', 'series'],
    stackedcolumn: ['category', 'series'],
    heatmap: ['x', 'y'],
    boxplot: ['category'],
    sankey: ['source', 'target'],
    line: ['x'],
    prioritymatrix: ['x', 'y'],
    chaingraph: ['node', 'node_kind'],
    kevbridge: ['technique', 'reach'],
};

var CONTRACTS = {
    treemap: ['label', 'value'],
    sankey: ['source', 'target', 'value'],
    heatmap: ['x', 'y', 'value'],
    boxplot: ['category', 'min', 'q1', 'median', 'q3', 'max'],
    bar: ['label', 'value'],
    // label, the date support ends as epoch milliseconds, and whether that date
    // has already passed. A point in time, not a span.
    timeline: ['label', 'ends_ms', 'state'],
    // One scheduled job per row: its name, the minute of the hour it runs at,
    // how it last finished, and how long that took.
    schedule: ['label', 'minute', 'state', 'seconds'],
    stackedbar: ['category', 'series', 'value'],
    stackedcolumn: ['category', 'series', 'value'],
    line: ['x', 'value'],
    donut: ['label', 'value'],
    // x = how likely the world is to exploit it, y = whether this copy answers
    // the network, value = findings, tier = what to do about it.
    prioritymatrix: ['x', 'y', 'value', 'tier'],
    chaingraph: ['source', 'source_kind', 'target', 'target_kind', 'value', 'edge_label', 'edge_class'],
    // technique on the long Y axis, reach class on the fixed X axis, value =
    // known-exploited CVEs in that cell. tier colours the cell by reach so one
    // internet-facing finding is drawn exactly as loud as a thousand loopback
    // ones. comment is optional and read only into the tooltip.
    kevbridge: ['technique', 'reach', 'value', 'tier', 'comment'],
};

/* How many of a contract's trailing columns a panel may leave out. The chain
 * reads edge_label and edge_class only when a search supplies them (the
 * routes page does, the CVE page's fix chain does not), and kevbridge reads
 * comment into the tooltip only. The check below used the full contract
 * length, which refused the CVE page's five-column chain with "needs 7
 * columns" the moment the two optional ones were added for routes. */
var OPTIONAL_TRAILING = {
    chaingraph: 2,
    kevbridge: 1,
};

/* Fixed colours for the values that carry meaning rather than magnitude.
 * Confidence and severity are ordered scales, and an ordered scale drawn in
 * an arbitrary palette invites the reader to compare the wrong things. */
var CATEGORY_COLOR = {
    // critical and high must not share a colour: severity is an ordered scale,
    // and two bands drawn identically read as one band twice the size.
    critical: '#a4302a', high: '#dc4e41',
    medium: '#f8be34', moderate: '#f8be34',
    low: '#708794',
    informational: '#5c6773', unrated: '#5c6773', unknown: '#5c6773',
    open: '#dc4e41', mitigated: '#53a051', removed: '#708794',
    // Reachability. Nothing here is green: green means fixed, and none of these
    // mean fixed. The calmest is a cool teal that reads as "later", not "fine".
    'answers any address': '#a4302a', 'answers one address': '#dc4e41',
    'loopback only': '#f8be34', 'no listening port': '#3f7d7a',
    'not assessed': '#6b5a2a',
    // Observed permitted traffic. Nothing here is green either, and the reason
    // is sharper than it is for reachability: "not observed" is the one thing
    // on that page a reader is most likely to misread as "safe". It means no
    // permitted flow was LOGGED, and a permitted rule nobody has used yet
    // produces no log line at all, so the calmest grade still gets the cool
    // teal that reads as "later" rather than anything that reads as "fine".
    // "unknown" is already mapped, to the same grey as every other absence of
    // a measurement in this app, which is exactly what it is.
    'confirmed observed': '#a4302a', 'historically observed': '#dc4e41',
    'not observed': '#3f7d7a',
    // Container lifecycle. Stopped is grey for parked, never green: a stopped
    // container is one docker start from being a running one.
    '1. running and published': '#a4302a',
    '2. running, not published': '#dc4e41',
    '4. stopped, still vulnerable': '#708794',
};

/* What to do about a cell, as opposed to how big it is.
 *
 * The priority matrix colours by TIER rather than by magnitude, and that
 * inversion is the whole point of it. Colouring by count would paint the
 * known-exploited-and-answering-the-internet cell the palest colour on the
 * panel, because it holds the smallest number. */
var TIER = {
    'act-now':      { fill: '#a4302a', text: '#ffffff' },
    'act-soon':     { fill: '#dc4e41', text: '#ffffff' },
    'plan':         { fill: '#f8be34', text: '#1a1d21' },
    'watch':        { fill: '#3f7d7a', text: '#f2f4f5' },
    'unknown-risk': { fill: '#6b5a2a', text: '#f8be34', dashed: true },
};
function categoryColor(name, fallback) {
    return CATEGORY_COLOR[String(name).toLowerCase()] || fallback;
}

/* Hues for identities that carry no ordering at all: an ecosystem, a weakness
 * class, a package name. Deliberately NOT the value ramp. Cycling RAMP here
 * would land some categories on its red end for no reason but their position
 * in a sort, which is the same manufactured alarm the absolute scale exists to
 * stop, arriving by accident. Nothing in this palette reads as danger and
 * nothing reads as fixed: no alarm red, no success green. They differ in hue
 * so they can be told apart, and not in intensity so none looks worse. */
var IDENTITY_PALETTE = [
    '#4a7fa5', '#3f7d7a', '#7b6ca8', '#5f8f5a', '#a07a4f',
    '#5a8ca8', '#8a6f9e', '#6d8f7a', '#94795c', '#4f6f8f',
];

function identityColor(name, i) {
    return CATEGORY_COLOR[String(name).toLowerCase()] ||
        IDENTITY_PALETTE[i % IDENTITY_PALETTE.length];
}

function buildTreemap(rows, t, config) {
    var mode = colorMode(config), data = [];
    for (var i = 0; i < rows.length; i++) {
        var v = num(rows[i][1]);
        if (v === null || v <= 0) { continue; }
        // An optional third column carries the probability the epss mode
        // colours by. Absent, a tile is unscored rather than assumed safe.
        var e = rows[i].length > 2 ? num(rows[i][2]) : null;
        data.push({ name: String(rows[i][0]), value: v, rkEpss: e });
    }
    if (!data.length) { return null; }
    data.forEach(function (d, di) {
        var band;
        if (mode === 'category') {
            d.itemStyle = { color: identityColor(d.name, di) };
            d.rkBand = '';
            return;
        }
        band = (mode === 'epss') ? epssBand(d.rkEpss) : magnitudeBand(d.value);
        d.itemStyle = { color: band.color };
        d.rkBand = band.label;
    });
    return {
        animation: false,
        tooltip: {
            backgroundColor: t.tooltipBg, borderColor: t.axis,
            textStyle: { color: t.text },
            formatter: function (p) {
                var band = p.data && p.data.rkBand;
                return escapeHtml(p.name) + '<br/><b>' + p.value + '</b> ' +
                    escapeHtml(config.valueLabel || 'CVEs') +
                    (band ? '<br/>' + escapeHtml(band) : '');
            },
        },
        series: [{
            type: 'treemap',
            roam: false,
            nodeClick: false,
            breadcrumb: { show: false },
            // The long tail is the point of using a treemap over the bar chart
            // it replaces, so small tiles are kept rather than rolled into an
            // "Other" block that hides exactly what we came to see.
            visibleMin: 0,
            label: {
                show: true, color: '#ffffff', fontSize: 11,
                overflow: 'truncate',
                formatter: function (p) { return p.name + '\n' + p.value; },
            },
            itemStyle: { borderColor: t.axis, borderWidth: 1, gapWidth: 1 },
            data: data,
        }],
    };
}

function buildSankey(rows, t, config) {
    var nodeSet = {};
    var links = [];
    for (var i = 0; i < rows.length; i++) {
        var src = String(rows[i][0] || '');
        var dst = String(rows[i][1] || '');
        var v = num(rows[i][2]);
        if (!src || !dst || v === null || v <= 0) { continue; }
        // A node named the same on both sides makes ECharts loop forever.
        if (src === dst) { continue; }
        nodeSet[src] = true;
        nodeSet[dst] = true;
        links.push({ source: src, target: dst, value: v });
    }
    if (!links.length) { return null; }
    var nodes = Object.keys(nodeSet).map(function (n) { return { name: n }; });
    return {
        animation: false,
        tooltip: {
            trigger: 'item', backgroundColor: t.tooltipBg, borderColor: t.axis,
            textStyle: { color: t.text },
            formatter: function (p) {
                if (p.dataType === 'edge') {
                    return escapeHtml(p.data.source) + ' &#8594; ' +
                        escapeHtml(p.data.target) + '<br/><b>' + p.data.value +
                        '</b> ' + escapeHtml(config.valueLabel || 'CVEs');
                }
                return '<b>' + escapeHtml(p.name) + '</b>';
            },
        },
        series: [{
            type: 'sankey',
            data: nodes,
            links: links,
            emphasis: { focus: 'adjacency' },
            lineStyle: { color: 'gradient', opacity: 0.35 },
            itemStyle: { borderWidth: 0 },
            // Room for the right-hand labels, which are technique names and
            // run long. Without this they overflow the panel entirely.
            right: 190,
            left: 20,
            label: {
                color: t.text, fontSize: 11,
                formatter: function (p) { return shorten(p.name, 30); },
            },
        }],
    };
}

function buildHeatmap(rows, t, config) {
    var xs = [], ys = [], xi = {}, yi = {}, data = [];
    for (var i = 0; i < rows.length; i++) {
        var x = String(rows[i][0] || ''), y = String(rows[i][1] || '');
        var v = num(rows[i][2]);
        if (!x || !y || v === null) { continue; }
        if (!(x in xi)) { xi[x] = xs.length; xs.push(x); }
        if (!(y in yi)) { yi[y] = ys.length; ys.push(y); }
        data.push([xi[x], yi[y], v]);
    }
    if (!data.length) { return null; }
    return {
        animation: false,
        tooltip: {
            backgroundColor: t.tooltipBg, borderColor: t.axis,
            textStyle: { color: t.text },
            formatter: function (p) {
                return escapeHtml(ys[p.value[1]]) + '<br/>' +
                    escapeHtml(xs[p.value[0]]) + '<br/><b>' + p.value[2] +
                    '</b> ' + escapeHtml(config.valueLabel || 'CVEs');
            },
        },
        grid: { left: 140, right: 20, top: 60, bottom: 90, containLabel: false },
        xAxis: {
            type: 'category', data: xs,
            // No split area on this axis. ECharts draws split areas as
            // alternating translucent bands, and with both axes drawing them
            // the two overlays multiply into a chequerboard of four
            // intensities -- with the top-left cell, where both bands are at
            // their most transparent, showing bare background. On a sparse
            // matrix, where most cells carry no data and nothing is painted
            // over the bands, that corner reads as a hole in the grid.
            splitArea: { show: false },
            axisLabel: {
                color: t.muted, rotate: 40, fontSize: 10, interval: 0,
                formatter: function (v) { return shorten(v, 24); },
            },
            axisLine: { lineStyle: { color: t.axis } },
        },
        yAxis: {
            type: 'category', data: ys,
            // Row striping only, and in this theme's own colours. The default
            // band colours are light greys meant for a light background, which
            // on this theme lift the whole plot area away from the panel it
            // sits in.
            splitArea: {
                show: true,
                areaStyle: { color: [t.tooltipBg, 'rgba(0,0,0,0)'] },
            },
            axisLabel: {
                color: t.muted, fontSize: 10, width: 130, overflow: 'truncate',
                formatter: function (v) { return shorten(v, 26); },
            },
            axisLine: { lineStyle: { color: t.axis } },
        },
        // Piecewise on fixed bounds, not a continuous ramp to this fleet's own
        // max. The legend then reads as a key rather than as a thermometer,
        // and two installs can be compared by colour at all.
        visualMap: {
            type: 'piecewise', orient: 'horizontal', left: 'center', bottom: 5,
            textStyle: { color: t.muted }, itemWidth: 14, itemHeight: 10,
            pieces: MAGNITUDE.map(function (b, i) {
                var lo = i === 0 ? 0 : MAGNITUDE[i - 1].max + 1;
                var piece = { color: b.color, label: b.label, gte: lo };
                if (b.max !== Infinity) { piece.lte = b.max; }
                return piece;
            }),
        },
        series: [{
            type: 'heatmap', data: data,
            label: { show: false },
            itemStyle: { borderColor: t.axis, borderWidth: 1 },
            emphasis: { itemStyle: { borderColor: t.text, borderWidth: 1 } },
        }],
    };
}

/* EPSS bands, on FIRST's own absolute scale rather than stretched across
 * whatever this fleet happens to have.
 *
 * A relative ramp would always produce a full spectrum -- the worst thing
 * present would glow red even if it were a 0.4% chance of exploitation -- and
 * on a security dashboard that manufactures alarm out of arithmetic. These
 * thresholds mean the same thing on every install, so a pale chart is a real
 * statement: nothing here is especially likely to be exploited.
 */
function epssBand(v) {
    if (v === null) { return { color: '#2b3a4a', label: 'unscored' }; }
    if (v >= 0.5) { return { color: '#dc4e41', label: '50%+ chance' }; }
    if (v >= 0.1) { return { color: '#f8be34', label: '10-50%' }; }
    if (v >= 0.01) { return { color: '#6e9c4f', label: '1-10%' }; }
    return { color: '#3f7d7a', label: 'under 1%' };
}

function boxplotColorMode(config) {
    var raw = String((config && config.colorScale) || '').trim().toLowerCase();
    if (raw === 'epss' || raw === 'severity' || raw === 'neutral') { return raw; }
    var lbl = String((config && config.valueLabel) || '');
    return /epss/i.test(lbl) ? 'epss' : 'neutral';
}

function formatBoxplotValue(val, mode, unit, isFractionEpss) {
    if (val === null || val === undefined || isNaN(Number(val))) { return ''; }
    var n = Number(val);
    if (mode === 'epss' && isFractionEpss) {
        return (Math.round(n * 1000) / 10) + '%';
    }
    if (unit === '%') {
        return (Math.round(n * 10) / 10) + '%';
    }
    var rounded = Math.round(n * 10) / 10;
    return unit ? (rounded + ' ' + unit) : String(rounded);
}

function buildBoxplot(rows, t, config) {
    var mode = boxplotColorMode(config);
    var unit = String((config && config.valueUnit) || '').trim();
    if (!unit && mode === 'epss') { unit = '%'; }
    if (!unit && /\bdays?\b/i.test(String((config && config.valueLabel) || ''))) { unit = 'days'; }
    var cats = [], data = [], maxVal = 0;
    for (var i = 0; i < rows.length; i++) {
        var c = String(rows[i][0] || '');
        var lo = num(rows[i][1]), q1 = num(rows[i][2]), med = num(rows[i][3]),
            q3 = num(rows[i][4]), hi = num(rows[i][5]);
        if (!c || lo === null || q1 === null || med === null || q3 === null || hi === null) {
            continue;
        }
        if (hi > maxVal) { maxVal = hi; }
        cats.push(c);
        var color;
        if (mode === 'epss') {
            // EPSS scale (0..1) uses FIRST's absolute bands by whisker top.
            var score = hi > 1 ? (hi / 100) : hi;
            color = epssBand(score).color;
        } else if (mode === 'severity') {
            color = categoryColor(c, '#4a7fa5');
        } else {
            color = '#4a7fa5';
        }
        data.push({
            value: [lo, q1, med, q3, hi],
            itemStyle: {
                color: color + '33',
                borderColor: color,
                borderWidth: 1.5,
            },
        });
    }
    if (!data.length) { return null; }
    var isFractionEpss = (mode === 'epss' && maxVal <= 1);
    return {
        animation: false,
        tooltip: {
            trigger: 'item', backgroundColor: t.tooltipBg, borderColor: t.axis,
            textStyle: { color: t.text },
            formatter: function (p) {
                // p.value carries the category at index 0, so the five numbers
                // start at 1.
                var v = p.value;
                var head = '<b>' + escapeHtml(p.name) + '</b><br/>';
                if (mode === 'epss') {
                    var score = Number(v[5]) > 1 ? (Number(v[5]) / 100) : Number(v[5]);
                    var band = epssBand(score);
                    head += '<span style="color:' + band.color + '">most likely: ' +
                        band.label + '</span><br/>';
                }
                return head +
                    'max ' + escapeHtml(formatBoxplotValue(v[5], mode, unit, isFractionEpss)) +
                    '<br/>q3 ' + escapeHtml(formatBoxplotValue(v[4], mode, unit, isFractionEpss)) +
                    '<br/>median ' + escapeHtml(formatBoxplotValue(v[3], mode, unit, isFractionEpss)) +
                    '<br/>q1 ' + escapeHtml(formatBoxplotValue(v[2], mode, unit, isFractionEpss)) +
                    '<br/>min ' + escapeHtml(formatBoxplotValue(v[1], mode, unit, isFractionEpss));
            },
        },
        // containLabel lets ECharts measure the rotated labels and reserve
        // room for them. With it false, long technique names ran off the
        // bottom of the panel and the axis name was clipped at the top.
        grid: { left: 44, right: 24, top: 34, bottom: 12, containLabel: true },
        xAxis: {
            type: 'category', data: cats,
            axisLabel: {
                color: t.muted, rotate: 40, fontSize: 10, interval: 0,
                // Truncation is a backstop; containLabel handles the space.
                // Full names stay in the tooltip.
                formatter: function (v) { return shorten(v, 34); },
            },
            axisLine: { lineStyle: { color: t.axis } },
        },
        yAxis: {
            type: 'value', name: config.valueLabel || (unit || ''),
            // nameLocation end + a gap keeps the axis title inside the canvas;
            // at the default it sits on the very top pixel row and clips.
            nameLocation: 'end',
            nameGap: 16,
            nameTextStyle: { color: t.muted, align: 'left' },
            axisLabel: {
                color: t.muted, fontSize: 10,
                formatter: function (v) {
                    if (isFractionEpss) { return Math.round(Number(v) * 100) + '%'; }
                    if (unit === '%') { return v + '%'; }
                    return unit ? (v + ' ' + unit) : String(v);
                },
            },
            splitLine: { lineStyle: { color: t.axis } },
        },
        series: [{
            type: 'boxplot', data: data,
            emphasis: { itemStyle: { borderWidth: 2.5 } },
        }],
    };
}


/* A timeline of support end dates: one axis, one marker per product release at
 * the date its support ends, with a stem lifting the label clear of the axis.
 *
 * A point, not a bar. An end of support date is an instant, and a bar drawn
 * from today would encode a duration that is not in the data. A shared axis
 * also shows clustering, which one row per product destroys: a fleet whose
 * software all expires in the same quarter looks nothing like one that expires
 * steadily, and that is visible here and nowhere else.
 *
 * Labels alternate above and below the axis, which halves the height for the
 * same number of products and keeps the stems short enough to trace back to
 * the date they belong to. None is ever hidden when they collide; the panel
 * grows through rkMinHeight instead, for the reason the chain graph does.
 *
 * Columns: label, end of support epoch ms, state ("overdue" or not).
 */
/* The hour as a dial, because that is what this pipeline is: almost every
 * schedule in the app runs hourly, so one turn is one cycle.
 *
 * The centre carries the answer to the only question a reader actually has,
 * which is when the next thing happens and what it is. The ring is context: a
 * mark per job at its minute, coloured by how it last finished, and a lit arc
 * over the stretch of the hour the pipeline is working. The marks are texture
 * rather than a list, because which of thirty six is next matters far less
 * than whether the cycle is turning, and thirty six labels on a dial is a
 * smear rather than a legend.
 *
 * The hand marks the ring rather than sweeping from the middle. A hand from
 * the centre would cross the text that answers the question.
 *
 * Columns: label, minute of the hour, state, seconds the last run took.
 */
function buildSchedule(rows, t, config) {
    var jobs = [], i;
    for (i = 0; i < rows.length; i++) {
        var minute = num(rows[i][1]);
        if (minute === null || minute < 0 || minute > 59) { continue; }
        jobs.push({
            name: String(rows[i][0]),
            minute: minute,
            state: String(rows[i][2] === undefined ? '' : rows[i][2]).toLowerCase(),
            secs: num(rows[i][3]),
        });
    }
    if (!jobs.length) { return null; }
    jobs.sort(function (a, b) { return a.minute - b.minute; });

    // One mark per MINUTE, not per job. Ten of this app's minutes carry more
    // than one job and :20 carries three, and a scatter point per job put them
    // all at the same polar coordinate: identical marks stacked exactly on top
    // of each other, so the dial looked like a quiet minute and the tooltip
    // could only ever report whichever one the hit test happened to reach,
    // which was the last one drawn. Every job at a minute is now on the same
    // mark, the mark grows with how many there are, and the tooltip lists them.
    var slots = [], byMinute = {};
    for (i = 0; i < jobs.length; i++) {
        var key = String(jobs[i].minute);
        if (!byMinute[key]) {
            byMinute[key] = { minute: jobs[i].minute, jobs: [] };
            slots.push(byMinute[key]);
        }
        byMinute[key].jobs.push(jobs[i]);
    }

    var now = new Date();
    var nowMin = now.getMinutes() + now.getSeconds() / 60;
    var lo = slots[0].minute, hi = slots[slots.length - 1].minute;

    // The next one due, wrapping into the next hour when the cycle is done for
    // this one. Without the wrap the panel reads "next in 0 min" for the five
    // idle minutes at the top of every hour.
    var next = null;
    for (i = 0; i < slots.length; i++) {
        if (slots[i].minute > nowMin) { next = slots[i]; break; }
    }
    var mins;
    if (next) {
        mins = next.minute - nowMin;
    } else {
        next = slots[0];
        mins = (60 - nowMin) + next.minute;
    }
    var countdown = mins < 1 ? (Math.round(mins * 60) + ' s')
                             : (Math.round(mins) + ' min');

    function colour(state) {
        if (state === 'success' || state === 'completed') { return '#3f7d7a'; }
        if (!state || state === 'unknown') { return '#6b5a2a'; }
        return '#dc4e41';
    }

    // A failure must never hide behind a success it shares a minute with, so
    // the mark takes the worst state in its slot rather than the first or the
    // last. The tooltip still reports each job's own state.
    function rank(state) {
        if (state === 'success' || state === 'completed') { return 0; }
        if (!state || state === 'unknown') { return 1; }
        return 2;
    }
    function slotState(slot) {
        var worst = slot.jobs[0].state, j;
        for (j = 1; j < slot.jobs.length; j++) {
            if (rank(slot.jobs[j].state) > rank(worst)) { worst = slot.jobs[j].state; }
        }
        return worst;
    }

    function tookText(secs) {
        return (secs === null || secs === undefined)
            ? 'no run recorded' : ('last took ' + secs + ' s');
    }

    var arc = [];
    for (var m = lo; m <= hi; m += 0.5) { arc.push([25, m]); }

    return {
        animation: false,
        polar: { radius: ['62%', '88%'] },
        angleAxis: {
            type: 'value', min: 0, max: 60, startAngle: 90, clockwise: true,
            interval: 5,
            axisLine: { lineStyle: { color: t.axis } },
            axisTick: { show: false },
            axisLabel: {
                color: t.muted, fontSize: 10, margin: 6,
                formatter: function (v) {
                    return v === 60 ? '' : ':' + (v < 10 ? '0' : '') + v;
                },
            },
            splitLine: { lineStyle: { color: t.axis, opacity: 0.3 } },
        },
        radiusAxis: { type: 'value', min: 0, max: 30, show: false },
        tooltip: {
            backgroundColor: t.tooltipBg, borderColor: t.axis,
            textStyle: { color: t.text },
            formatter: function (p) {
                var d = p.data || {};
                var list = d.jobs || [];
                var mm = ':' + (p.value[1] < 10 ? '0' : '') + p.value[1];
                if (list.length === 1) {
                    return escapeHtml(String(list[0].name)) + '<br/>runs at ' + mm
                        + '<br/>' + tookText(list[0].secs);
                }
                var out = '<b>' + list.length + ' jobs at ' + mm + '</b>', k;
                for (k = 0; k < list.length; k++) {
                    out += '<br/><span style="display:inline-block;width:7px;height:7px;'
                        + 'border-radius:50%;margin-right:5px;background:'
                        + colour(list[k].state) + '"></span>'
                        + escapeHtml(String(list[k].name))
                        + ' <span style="opacity:.7">' + tookText(list[k].secs) + '</span>';
                }
                return out;
            },
        },
        series: [
            { type: 'line', coordinateSystem: 'polar', showSymbol: false,
              silent: true, data: arc,
              lineStyle: { color: '#3f7d7a', width: 9, opacity: 0.22 } },
            { type: 'scatter', coordinateSystem: 'polar',
              // The mark grows with the number of jobs sharing the minute, so a
              // busy slot reads as busy at a glance instead of as a single job.
              symbolSize: function (val, params) {
                  var n = ((params.data || {}).jobs || []).length || 1;
                  return Math.min(6 + (n - 1) * 3, 14);
              },
              data: slots.map(function (slot) {
                  return { value: [25, slot.minute], jobs: slot.jobs,
                           name: slot.jobs[0].name,
                           itemStyle: { color: colour(slotState(slot)), opacity: 0.9 } };
              }) },
            { type: 'line', coordinateSystem: 'polar', showSymbol: false,
              silent: true, data: [[0, nowMin], [29, nowMin]],
              lineStyle: { color: t.text, width: 2 } },
        ],
        graphic: [
            { type: 'text', left: 'center', top: '40%',
              style: { text: 'next in ' + countdown, fill: t.text,
                       fontSize: 19, fontWeight: 600, textAlign: 'center' } },
            { type: 'text', left: 'center', top: '49%',
              style: { text: next.jobs.length === 1
                             ? shorten(next.jobs[0].name, 34)
                             : shorten(next.jobs[0].name, 24) + '  +' + (next.jobs.length - 1) + ' more',
                       fill: '#d5d8dc',
                       fontSize: 11, textAlign: 'center' } },
            { type: 'text', left: 'center', top: '56%',
              style: { text: 'at :' + (next.minute < 10 ? '0' : '') + next.minute
                             + '  ·  ' + jobs.length + ' hourly jobs',
                       fill: t.muted, fontSize: 10, textAlign: 'center' } },
        ],
    };
}

function buildTimeline(rows, t, config) {
    var recs = [], lo = null, hi = null, i;
    for (i = 0; i < rows.length; i++) {
        var d = num(rows[i][1]);
        if (d === null) { continue; }
        recs.push({
            name: String(rows[i][0]),
            d: d,
            overdue: String(rows[i][2] === undefined ? '' : rows[i][2]) === 'overdue',
        });
        if (lo === null || d < lo) { lo = d; }
        if (hi === null || d > hi) { hi = d; }
    }
    if (!recs.length) { return null; }

    var now = Date.now();
    lo = Math.min(lo, now);
    hi = Math.max(hi, now);
    var pad = Math.max((hi - lo) * 0.06, 86400000);
    lo -= pad; hi += pad;
    var span = hi - lo || 1;

    // Lane packing, in date order, alternating sides. The pixel width is an
    // estimate because the builder runs before the panel is measured; it only
    // has to be close enough that two labels never share a lane when they would
    // overlap, and zoom only ever spreads them apart, so it errs safely.
    //
    // Each label reserves the interval it actually covers. A label hung to the
    // left of its marker occupies [x - w, x], not [x, x + w], and reserving the
    // wrong side is what let two names sit on top of one another.
    recs.sort(function (a, b) { return a.d - b.d; });
    var WIDTH = 1200, CHAR = 6.6, GAP = 20, up = [], down = [], maxLane = 1;
    for (i = 0; i < recs.length; i++) {
        var x = ((recs[i].d - lo) / span) * WIDTH;
        var w = recs[i].name.length * CHAR + GAP;
        // Hang it to the left only when the right would run off the panel.
        var right = (x + w) <= WIDTH;
        var a = right ? x : x - w;
        var b = right ? x + w : x;
        var side = (i % 2 === 1) ? down : up;
        var lane = 0;
        for (;;) {
            side[lane] = side[lane] || [];
            var clash = false;
            for (var k = 0; k < side[lane].length; k++) {
                if (!(b <= side[lane][k][0] || a >= side[lane][k][1])) { clash = true; break; }
            }
            if (!clash) { side[lane].push([a, b]); break; }
            lane++;
        }
        recs[i].right = right;
        recs[i].lane = (side === down ? -1 : 1) * (lane + 1);
        if (Math.abs(recs[i].lane) > maxLane) { maxLane = Math.abs(recs[i].lane); }
    }

    var pts = [];
    for (i = 0; i < recs.length; i++) {
        pts.push({
            // name, so a click reports the product the way every other chart
            // here reports what was clicked.
            name: recs[i].name,
            value: [recs[i].d, recs[i].lane, recs[i].name,
                    recs[i].overdue ? 1 : 0, recs[i].right ? 1 : 0],
        });
    }

    return {
        animation: false,
        rkMinHeight: 90 + (maxLane * 2 + 1) * 27,
        grid: { left: 10, right: 26, top: 16, bottom: 30, containLabel: true },
        tooltip: {
            backgroundColor: t.tooltipBg, borderColor: t.axis,
            textStyle: { color: t.text },
            formatter: function (p) {
                var when = new Date(p.value[0]).toISOString().slice(0, 10);
                return escapeHtml(String(p.value[2])) + '<br/>'
                    + (p.value[3] ? 'support ended ' : 'support ends ') + when;
            },
        },
        // Scroll to zoom in time, drag to pan. filterMode none so a marker
        // scrolled out of view keeps its lane and nothing reflows underneath.
        dataZoom: [{ type: 'inside', xAxisIndex: 0, filterMode: 'none' }],
        xAxis: {
            type: 'time', min: lo, max: hi,
            axisLine: { lineStyle: { color: t.axis } },
            axisLabel: { color: t.muted },
            splitLine: { show: true, lineStyle: { color: t.axis, opacity: 0.35 } },
        },
        yAxis: {
            type: 'value', min: -(maxLane + 0.9), max: maxLane + 0.9, show: false,
        },
        series: [{
            type: 'custom',
            encode: { x: 0, y: 1 },
            data: pts,
            renderItem: function (params, api) {
                var d = api.value(0), lane = api.value(1), name = String(api.value(2));
                var colour = api.value(3) ? '#dc4e41' : '#3f7d7a';
                var right = !!api.value(4);
                var base = api.coord([d, 0]);
                var tip = api.coord([d, lane]);
                return {
                    type: 'group',
                    children: [
                        { type: 'line',
                          shape: { x1: base[0], y1: base[1], x2: tip[0], y2: tip[1] },
                          style: { stroke: colour, lineWidth: 1, opacity: 0.5 } },
                        { type: 'circle', shape: { cx: base[0], cy: base[1], r: 3 },
                          style: { fill: colour } },
                        { type: 'circle', shape: { cx: tip[0], cy: tip[1], r: 5 },
                          style: { fill: colour } },
                        { type: 'text',
                          style: { text: name, x: tip[0] + (right ? 10 : -10),
                                   y: tip[1] - 6, fill: t.text, fontSize: 11,
                                   textAlign: right ? 'left' : 'right' } },
                    ],
                };
            },
            markLine: {
                silent: true, symbol: 'none',
                lineStyle: { color: t.muted, type: 'dashed', width: 1 },
                label: { show: true, formatter: 'today', color: t.muted,
                         fontSize: 10, position: 'start' },
                data: [{ xAxis: now }],
            },
        }],
    };
}

function buildBar(rows, t, config) {
    var cats = [], vals = [];
    for (var i = 0; i < rows.length; i++) {
        var v = num(rows[i][1]);
        if (v === null) { continue; }
        cats.push(String(rows[i][0]));
        vals.push(v);
    }
    if (!cats.length) { return null; }
    return {
        animation: false,
        tooltip: {
            trigger: 'axis', backgroundColor: t.tooltipBg, borderColor: t.axis,
            textStyle: { color: t.text },
        },
        grid: { left: 44, right: 24, top: 34, bottom: 12, containLabel: true },
        xAxis: {
            type: 'category', data: cats,
            axisLabel: {
                color: t.muted, rotate: 40, fontSize: 10, interval: 0,
                formatter: function (v) { return shorten(v, 34); },
            },
            axisLine: { lineStyle: { color: t.axis } },
        },
        yAxis: {
            type: 'value', name: config.valueLabel || '',
            nameLocation: 'end', nameGap: 16,
            nameTextStyle: { color: t.muted, align: 'left' },
            axisLabel: { color: t.muted, fontSize: 10 },
            splitLine: { lineStyle: { color: t.axis } },
        },
        series: [{
            type: 'bar',
            data: vals.map(function (v, i) {
                var color = colorMode(config) === 'category'
                    ? identityColor(cats[i], i)
                    : magnitudeBand(v).color;
                return { value: v, itemStyle: { color: color } };
            }),
        }],
    };
}

/* A donut rather than a pie: the hole gives the total somewhere to live, and
 * the eye compares arc length instead of trying to judge wedge area. Kept for
 * small ordered category sets only -- anything with a long tail belongs in a
 * bar or treemap. */
function buildDonut(rows, t, config) {
    var data = [], total = 0;
    for (var i = 0; i < rows.length; i++) {
        var v = num(rows[i][1]);
        if (v === null || v <= 0) { continue; }
        var name = String(rows[i][0]);
        total += v;
        data.push({
            name: name, value: v,
            itemStyle: { color: categoryColor(name, RAMP[i % RAMP.length]) },
        });
    }
    if (!data.length) { return null; }
    return {
        animation: false,
        tooltip: {
            trigger: 'item', backgroundColor: t.tooltipBg, borderColor: t.axis,
            textStyle: { color: t.text },
            formatter: function (p) {
                return escapeHtml(p.name) + '<br/><b>' + p.value + '</b> ' +
                    escapeHtml(config.valueLabel || 'findings') +
                    ' (' + p.percent + '%)';
            },
        },
        legend: { orient: 'vertical', right: 10, top: 'center',
                  textStyle: { color: t.muted, fontSize: 11 } },
        series: [{
            type: 'pie', radius: ['45%', '72%'], center: ['38%', '50%'],
            avoidLabelOverlap: true,
            itemStyle: { borderColor: t.tooltipBg, borderWidth: 2 },
            label: { color: t.text, fontSize: 11,
                     formatter: function (p) { return p.name + '\n' + p.value; } },
            labelLine: { lineStyle: { color: t.axis } },
            data: data,
        }],
    };
}

function buildStackedColumn(rows, t, config) {
    return stacked(rows, t, config, false);
}

function buildStackedBar(rows, t, config) {
    return stacked(rows, t, config, true);
}

function stacked(rows, t, config, horizontal) {
    var cats = [], seriesNames = [], byName = {};
    for (var i = 0; i < rows.length; i++) {
        var c = String(rows[i][0] || ''), sname = String(rows[i][1] || '');
        var v = num(rows[i][2]);
        if (!c || v === null) { continue; }
        if (cats.indexOf(c) === -1) { cats.push(c); }
        if (!(sname in byName)) { byName[sname] = {}; seriesNames.push(sname); }
        byName[sname][c] = (byName[sname][c] || 0) + v;
    }
    if (!cats.length) { return null; }
    var useConf = String((config && config.colorScale) || '').toLowerCase() === 'confidence';
    var series = seriesNames.map(function (sname, i) {
        var col = useConf
            ? (CONFIDENCE_COLOR[String(sname).toLowerCase()] || IDENTITY_PALETTE[i % IDENTITY_PALETTE.length])
            : categoryColor(sname, RAMP[i % RAMP.length]);
        return {
            name: sname, type: 'bar', stack: 'total',
            itemStyle: { color: col },
            emphasis: { focus: 'series' },
            data: cats.map(function (c) { return byName[sname][c] || 0; }),
        };
    });
    var catAxis = {
        type: 'category', data: cats, inverse: horizontal,
        axisLabel: {
            color: t.muted, fontSize: 10,
            rotate: horizontal ? 0 : 40,
            // Horizontal bars carry the category name flat on the y axis with
            // containLabel making room, so they can afford real words: at 24
            // characters "Restrict File and Directory Permissions" was cut to a
            // stub and the operator had to hover every row to learn which
            // control it was. Vertical labels are rotated 40 degrees where
            // every character costs height, so they keep the short budget.
            formatter: function (v) { return shorten(v, horizontal ? 44 : 24); },
        },
        axisLine: { lineStyle: { color: t.axis } },
    };
    var valAxis = {
        type: 'value', axisLabel: { color: t.muted, fontSize: 10 },
        splitLine: { lineStyle: { color: t.axis } },
    };
    return {
        animation: false,
        tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' },
                   backgroundColor: t.tooltipBg, borderColor: t.axis,
                   textStyle: { color: t.text } },
        // A legend that repeats the axis labels is noise. It only earns its
        // space when a category is actually made of several series.
        legend: {
            show: series.length > 1 && cats.length !== series.length,
            textStyle: { color: t.muted, fontSize: 11 }, top: 0,
        },
        // containLabel in both orientations: horizontal carries long category
        // names on the y axis, vertical carries rotated dates on the x, and
        // both were being clipped by fixed margins.
        grid: { left: 44, right: 24, top: 40, bottom: 12, containLabel: true },
        xAxis: horizontal ? valAxis : catAxis,
        yAxis: horizontal ? catAxis : valAxis,
        series: series,
    };
}

function buildLine(rows, t, config) {
    var xs = [], vals = [];
    for (var i = 0; i < rows.length; i++) {
        var v = num(rows[i][1]);
        if (v === null) { continue; }
        xs.push(String(rows[i][0]));
        vals.push(v);
    }
    if (!xs.length) { return null; }
    return {
        animation: false,
        tooltip: { trigger: 'axis', backgroundColor: t.tooltipBg,
                   borderColor: t.axis, textStyle: { color: t.text } },
        grid: { left: 44, right: 24, top: 34, bottom: 12, containLabel: true },
        xAxis: { type: 'category', data: xs, boundaryGap: false,
                 axisLabel: { color: t.muted, fontSize: 10, rotate: 30 },
                 axisLine: { lineStyle: { color: t.axis } } },
        yAxis: { type: 'value', name: config.valueLabel || '',
                 nameLocation: 'end', nameGap: 16,
                 nameTextStyle: { color: t.muted, align: 'left' },
                 axisLabel: { color: t.muted, fontSize: 10 },
                 splitLine: { lineStyle: { color: t.axis } } },
        series: [{
            type: 'line', data: vals, smooth: false, showSymbol: true,
            symbolSize: 5,
            itemStyle: { color: SEMANTIC.warn },
            lineStyle: { color: SEMANTIC.warn, width: 2 },
            areaStyle: { color: 'rgba(248,190,52,0.12)' },
        }],
    };
}

/* Node/cell keys join two fields, so they need a separator that cannot occur
 * inside a package name, a container name or a CVE id. Unit Separator is the
 * character that exists for exactly this and nothing else. */
var RK_SEP = String.fromCharCode(31);

/* The priority matrix: what to do, not how much there is.
 *
 * Reachability and exploit likelihood are orthogonal -- EPSS and KEV say how
 * likely the world is to exploit something, reachability says whether this
 * copy answers the network -- so the natural shape is a matrix.
 *
 * The decisive property is what it does with 16,417 against 6. Every
 * area-based encoding -- sankey ribbon, treemap tile, pie wedge -- draws six
 * findings as a sub-pixel hairline beside sixteen thousand: a panel built to
 * make six findings visible that renders them invisible. In a matrix area
 * encodes nothing, both numbers are typeset the same size, and the six sits in
 * a maroon cell at the top while the sixteen thousand sits in a cool one at the
 * bottom. Visual weight runs against volume, which is the whole argument.
 *
 * Axes come from fixed lists, so a row is drawn even when it is empty. "No
 * known-exploited CVE answers the network" is worth seeing; a missing row is
 * an ambiguity.
 */
/* Severity order, used only to resolve a collision. Each cell of the matrix
 * should carry exactly one tier -- the SPL derives tier from reach and exploit
 * class, so two rows landing in the same cell with different tiers means the
 * search changed. Keeping the worse one is the only safe way to lose that
 * argument: a cell that should read act-now must never be drawn as watch
 * because a calmer row happened to arrive second. */
var TIER_RANK = { 'act-now': 5, 'act-soon': 4, 'unknown-risk': 3, 'plan': 2, 'watch': 1 };

var REACH_ROWS = ['answers any address', 'answers one address', 'loopback only',
                  'no listening port', 'not assessed'];
var EXPLOIT_COLS = ['KEV', 'EPSS 50%+', 'EPSS 10-50%', 'EPSS 1-10%',
                    'EPSS under 1%', 'unscored'];

function buildPriorityMatrix(rows, t, config) {
    var xs = EXPLOIT_COLS.slice(), ys = REACH_ROWS.slice(), cell = {}, i;
    for (i = 0; i < rows.length; i++) {
        var x = String(rows[i][0] === null ? '' : rows[i][0]);
        var y = String(rows[i][1] === null ? '' : rows[i][1]);
        var v = num(rows[i][2]);
        if (!x || !y || v === null) { continue; }
        if (xs.indexOf(x) === -1) { xs.push(x); }
        if (ys.indexOf(y) === -1) { ys.push(y); }
        var k = x + RK_SEP + y, prev = cell[k];
        var tier = String(rows[i].length > 3 && rows[i][3] ? rows[i][3] : 'unknown-risk');
        if (prev && (TIER_RANK[prev.tier] || 0) > (TIER_RANK[tier] || 0)) { tier = prev.tier; }
        cell[k] = {
            v: (prev ? prev.v : 0) + v,
            tier: tier,
            note: rows[i].length > 4 && rows[i][4] ? String(rows[i][4]) : '',
        };
    }
    // ECharts draws a category y axis bottom-up. Without this the most
    // reachable row lands at the bottom and the picture reads upside down.
    ys = ys.slice().reverse();

    var data = [];
    for (var yi = 0; yi < ys.length; yi++) {
        for (var xi = 0; xi < xs.length; xi++) {
            var c = cell[xs[xi] + RK_SEP + ys[yi]];
            var v2 = c ? c.v : 0, st, lc, fw;
            if (v2 === 0) {
                st = { color: t.tooltipBg, borderColor: t.axis, borderWidth: 1 };
                lc = t.muted;
                fw = 'normal';
            } else {
                // An unrecognised tier falls back to unknown-risk, never to watch.
                var tt = TIER[c.tier] || TIER['unknown-risk'];
                st = {
                    color: tt.fill,
                    borderColor: tt.dashed ? tt.text : t.axis,
                    borderWidth: tt.dashed ? 2 : 1,
                    borderType: tt.dashed ? 'dashed' : 'solid',
                };
                lc = tt.text;
                fw = 'bold';
            }
            data.push({
                value: [xi, yi, v2],
                itemStyle: st,
                label: { color: lc, fontWeight: fw },
                rkNote: c ? c.note : '',
                rkTier: c ? c.tier : '',
            });
        }
    }

    return {
        animation: false,
        tooltip: {
            trigger: 'item',
            backgroundColor: t.tooltipBg,
            borderColor: t.axis,
            textStyle: { color: t.text },
            formatter: function (p) {
                var yy = ys[p.value[1]], xx = xs[p.value[0]];
                if (p.value[2] === 0) {
                    return escapeHtml(yy) + '<br/>' + escapeHtml(xx) +
                        '<br/><b>0</b> open findings here.';
                }
                return '<b>' + Number(p.value[2]).toLocaleString() + '</b> open findings' +
                    '<br/>' + escapeHtml(yy) + '<br/>' + escapeHtml(xx) +
                    (p.data.rkNote ? '<br/><span style="color:' + t.muted + '">' +
                        escapeHtml(p.data.rkNote) + '</span>' : '') +
                    '<br/><span style="color:' + t.muted + '">priority: ' +
                    escapeHtml(p.data.rkTier) + '</span>';
            },
        },
        grid: { left: 178, right: 22, top: 64, bottom: 20, containLabel: false },
        xAxis: {
            type: 'category', position: 'top', data: xs,
            splitArea: { show: false },
            axisTick: { show: false },
            axisLine: { lineStyle: { color: t.axis } },
            axisLabel: { color: t.muted, fontSize: 11, interval: 0 },
            name: 'how likely the world is to exploit it',
            nameLocation: 'middle', nameGap: 36,
            nameTextStyle: { color: t.muted, fontSize: 10 },
        },
        yAxis: {
            type: 'category', data: ys,
            splitArea: { show: true,
                         areaStyle: { color: [t.tooltipBg, 'rgba(0,0,0,0)'] } },
            axisTick: { show: false },
            axisLine: { lineStyle: { color: t.axis } },
            axisLabel: { color: t.muted, fontSize: 11, interval: 0,
                         width: 166, overflow: 'truncate' },
            name: 'whether this copy answers the network',
            nameLocation: 'middle', nameGap: 162, nameRotate: 90,
            nameTextStyle: { color: t.muted, fontSize: 10 },
        },
        series: [{
            type: 'heatmap',
            data: data,
            label: {
                show: true, fontSize: 13,
                formatter: function (p) {
                    return p.value[2] === 0 ? '0' : Number(p.value[2]).toLocaleString();
                },
            },
            itemStyle: { borderColor: t.axis, borderWidth: 1 },
            emphasis: { itemStyle: { borderColor: t.text, borderWidth: 2 } },
        }],
    };
}

/* The KEV to ATT&CK bridge: techniques known to be used against the fleet's
 * known-exploited CVEs, laid against whether this copy answers the network.
 *
 * The Y axis is one row per technique that a KEV finding maps to. The X axis is
 * the five reach classes, worst on the left, drawn even when a column is empty
 * so an empty "answers any address" column is a statement rather than a gap.
 * The cell is coloured by reach, not by count: a single known-exploited finding
 * answering the internet is the loudest thing on the page, and a thousand on a
 * closed port stay quiet, which is the whole point of the reach axis. This is
 * the prioritymatrix inversion applied to a different pair of axes, and it
 * reuses the same TIER palette so the two pages read the same way.
 *
 * A count ramp would be exactly wrong here. It would paint the technique with
 * the most CVEs brightest whether or not any copy is reachable, which is the
 * "the world is scared" signal the app already has twice over in EPSS and KEV.
 * The only thing this page adds is "and it is reachable HERE", so reach is what
 * colours it.
 */
function buildKevBridge(rows, t, config) {
    var xs = REACH_ROWS.slice(), ys = [], cell = {}, i;
    // Map a reach class to the priority tier that colours its column.
    var REACH_TIER = {
        'answers any address': 'act-now',
        'answers one address': 'act-soon',
        'loopback only': 'plan',
        'no listening port': 'watch',
        'not assessed': 'unknown-risk',
    };
    for (i = 0; i < rows.length; i++) {
        var y = String(rows[i][0] === null ? '' : rows[i][0]);
        var x = String(rows[i][1] === null ? '' : rows[i][1]);
        var v = num(rows[i][2]);
        if (!y || !x || v === null) { continue; }
        if (ys.indexOf(y) === -1) { ys.push(y); }
        if (xs.indexOf(x) === -1) { xs.push(x); }
        var tier = String(rows[i].length > 3 && rows[i][3] ? rows[i][3]
                          : (REACH_TIER[x] || 'unknown-risk'));
        var note = rows[i].length > 4 && rows[i][4] ? String(rows[i][4]) : '';
        var k = x + RK_SEP + y, prev = cell[k];
        cell[k] = { v: (prev ? prev.v : 0) + v, tier: tier,
                    note: note || (prev ? prev.note : '') };
    }
    // Sort techniques so the worst reach sits at the top of the panel, which is
    // where the eye starts and where the action list belongs. ECharts draws a
    // category y axis bottom-up, so the worst must be LAST in the array.
    var reachRank = {};
    for (i = 0; i < REACH_ROWS.length; i++) { reachRank[REACH_ROWS[i]] = REACH_ROWS.length - i; }
    function worstReach(techName) {
        var best = 0;
        for (var xi = 0; xi < xs.length; xi++) {
            if (cell[xs[xi] + RK_SEP + techName]) {
                best = Math.max(best, reachRank[xs[xi]] || 0);
            }
        }
        return best;
    }
    ys.sort(function (a, b) { return worstReach(a) - worstReach(b); });

    var data = [];
    for (var yi = 0; yi < ys.length; yi++) {
        for (var xi2 = 0; xi2 < xs.length; xi2++) {
            var c = cell[xs[xi2] + RK_SEP + ys[yi]];
            var v2 = c ? c.v : 0, st, lc, fw;
            if (v2 === 0) {
                st = { color: t.tooltipBg, borderColor: t.axis, borderWidth: 1 };
                lc = t.muted; fw = 'normal';
            } else {
                var tt = TIER[c.tier] || TIER['unknown-risk'];
                st = { color: tt.fill, borderColor: t.axis, borderWidth: 1 };
                lc = tt.text; fw = 'bold';
            }
            data.push({
                value: [xi2, yi, v2],
                itemStyle: st,
                label: { color: lc, fontWeight: fw },
                rkNote: c ? c.note : '',
                rkTier: c ? c.tier : '',
            });
        }
    }
    var rowH = 26, plotH = Math.max(ys.length * rowH, rowH);

    return {
        animation: false,
        tooltip: {
            trigger: 'item',
            backgroundColor: t.tooltipBg, borderColor: t.axis,
            textStyle: { color: t.text },
            // The note is MITRE's own sentence on how the CVE is exploited, and
            // some of those sentences are paragraphs. Unwrapped, the tooltip grew
            // to the width of the longest one and clipped both viewport edges.
            // confine keeps it inside the chart, the css caps the width and lets
            // the text wrap, and the note itself is cut at a sentence-ish length
            // because a tooltip is a glance, not the place to read MITRE's essay.
            confine: true,
            extraCssText: 'max-width: 440px; white-space: normal;',
            formatter: function (p) {
                var yy = ys[p.value[1]], xx = xs[p.value[0]];
                if (p.value[2] === 0) {
                    return escapeHtml(yy) + '<br/>' + escapeHtml(xx) +
                        '<br/><b>0</b> known-exploited CVEs here.';
                }
                return '<b>' + Number(p.value[2]).toLocaleString() +
                    '</b> known-exploited CVEs<br/>' + escapeHtml(yy) +
                    '<br/>' + escapeHtml(xx) +
                    (p.data.rkNote ? '<br/><span style="color:' + t.muted + '">' +
                        escapeHtml(shorten(p.data.rkNote, 240)) + '</span>' : '');
            },
        },
        grid: { left: 344, right: 22, top: 64, bottom: 20, containLabel: false },
        xAxis: {
            type: 'category', position: 'top', data: xs,
            splitArea: { show: false }, axisTick: { show: false },
            axisLine: { lineStyle: { color: t.axis } },
            axisLabel: { color: t.muted, fontSize: 11, interval: 0 },
            name: 'whether this copy answers the network',
            nameLocation: 'middle', nameGap: 36,
            nameTextStyle: { color: t.muted, fontSize: 10 },
        },
        yAxis: {
            type: 'category', data: ys,
            splitArea: { show: true,
                         areaStyle: { color: [t.tooltipBg, 'rgba(0,0,0,0)'] } },
            axisTick: { show: false },
            axisLine: { lineStyle: { color: t.axis } },
            axisLabel: { color: t.muted, fontSize: 11, interval: 0,
                         width: 330, overflow: 'truncate' },
        },
        series: [{
            type: 'heatmap', data: data,
            label: { show: true, fontSize: 12,
                     formatter: function (p) {
                         return p.value[2] === 0 ? '' : Number(p.value[2]).toLocaleString();
                     } },
            itemStyle: { borderColor: t.axis, borderWidth: 1 },
            emphasis: { itemStyle: { borderColor: t.text, borderWidth: 2 } },
        }],
        rkMinHeight: plotH + 84,
    };
}

/* The chain: network edge -> listening process -> container -> package -> CVE.
 *
 * This is the one picture only this collector can draw. It follows a published
 * port through the process holding it, into the container answering it, to the
 * package inside, to the CVE. Laid out as a fixed five-column DAG rather than a
 * force graph, because a picture that rearranges itself between two loads of
 * the same data is a picture nobody trusts.
 *
 * A sankey was the cheaper option and is wrong here. Sankey takes a node's
 * column from its depth in the flow, and these chains have two different
 * depths -- a host process is four hops, a containerised one is five -- so host
 * packages would land in column three and container packages in column four,
 * asserting they are different kinds of thing when the only difference is that
 * one hop exists. A tree is wrong for the opposite reason: it duplicates shared
 * nodes, and convergence -- three exposed services ending at one library -- is
 * exactly what the operator came to see.
 *
 * Node identity is (layer, name), never name alone. A container called nginx
 * and a package called nginx are different things, and merging them would draw
 * a chain that does not exist.
 */
var CHAIN_KIND = {
    'edge':            { layer: 0, color: '#dc4e41' },
    'listener':        { layer: 1, color: '#f8be34' },
    // A port that answers with no process attributed to it. Drawn dashed
    // because it is a hole in what the collector could see, which is a
    // different thing from a hop that is known and harmless.
    'listener-unknown': { layer: 1, color: '#6b5a2a', dashed: true },
    'container':       { layer: 2, color: '#7cc0ec' },
    'package':         { layer: 3, color: '#6e9c4f' },
    'package-unknown': { layer: 3, color: '#6b5a2a', dashed: true },
    'cve':             { layer: 4, color: '#708794' },
    'cve-kev':         { layer: 4, color: '#a4302a' },
    // Grouped summary node ("N more in <package>"). Dashed so it reads as a
    // roll-up rather than a single CVE id, with its own group drilldown action.
    'cve-group':       { layer: 4, color: '#5c6773', dashed: true },
};
var CHAIN_LAYERS = ['network edge', 'listening process', 'container', 'package', 'CVE'];

function chainNodeLabel(id) {
    var s = String(id);
    return s.slice(s.indexOf(RK_SEP) + 1);
}

// The chain draws a fixed set of columns and consolidates the nodes in each one
// when a column gets crowded. That shape is not specific to the exposure story
// it was written for, so a panel can supply its own columns as
// "kind:Label,kind:Label" in layer order. The encyclopaedia reuses it for
// package, fixed version and CVE rather than growing a second graph
// visualization that would then have to be kept in step with this one.
function chainSchema(config) {
    var spec = String((config && config.chainKinds) || '').trim();
    if (!spec) { return { kinds: CHAIN_KIND, layers: CHAIN_LAYERS }; }
    var kinds = {}, layers = [];
    var palette = ['#dc4e41', '#f8be34', '#7cc0ec', '#6e9c4f', '#708794'];
    spec.split(',').forEach(function (pair) {
        var bits = String(pair).split(':');
        var kind = (bits[0] || '').trim();
        if (!kind) { return; }
        kinds[kind] = { layer: layers.length, color: palette[layers.length % palette.length] };
        layers.push((bits[1] || kind).trim());
    });
    // A row may name its column outright as "N:kind" (see place() in
    // buildChainGraph). Then the kind decides only the colour, and a kind
    // that is not a column of its own still needs one: the built-in names
    // get their usual colours so a routes page can say "3:port" and have the
    // port colour in column 3 without declaring a port column.
    var builtin = { entry: '#dc4e41', host: '#f8be34', port: '#7cc0ec', package: '#6e9c4f', cve: '#708794',
                    'cve-kev': '#a4302a', listener: '#f8be34', edge: '#dc4e41' };
    Object.keys(builtin).forEach(function (k) {
        if (!kinds[k]) { kinds[k] = { layer: layers.length - 1, color: builtin[k] }; }
    });
    return layers.length ? { kinds: kinds, layers: layers }
                         : { kinds: CHAIN_KIND, layers: CHAIN_LAYERS };
}

function buildChainGraph(rows, t, config) {
    var nodes = {}, links = [], i, vmax = 0;
    var schema = chainSchema(config);
    var KINDS = schema.kinds;
    var LAYERS = schema.layers;

    // A kind written as "3:host" puts the node in column 3 with the colour
    // of "host". The chain's own contract is one column per KIND, which is
    // right for the exposure page (edge, listener, package, CVE are a fixed
    // order) and wrong for a route, where the question is how many hops out
    // a host sits: two hosts reached at hop 1 and hop 3 must not share a
    // column. The dashboard decides the column, the kind decides the colour,
    // and the layer labels come from chainKinds by position as before.
    function place(kind) {
        var m = /^(\d+):(.*)$/.exec(String(kind || ''));
        var base = m ? m[2] : kind;
        var k = KINDS[base] || { layer: LAYERS.length - 1, color: '#6b5a2a', dashed: true };
        var layer = m ? Math.min(parseInt(m[1], 10), LAYERS.length - 1) : k.layer;
        return { layer: layer, color: k.color, dashed: !!k.dashed, kind: base };
    }
    function touch(name, kind, v) {
        var k = place(kind);
        var id = k.layer + RK_SEP + name;
        if (!nodes[id]) {
            nodes[id] = { id: id, name: name, layer: k.layer, kind: k.kind,
                          color: k.color, dashed: k.dashed, v: 0 };
        }
        if (v > nodes[id].v) { nodes[id].v = v; }
        return id;
    }

    for (i = 0; i < rows.length; i++) {
        var sName = String(rows[i][0] === null ? '' : rows[i][0]);
        var sKind = String(rows[i][1] === null ? '' : rows[i][1]);
        var tName = String(rows[i][2] === null ? '' : rows[i][2]);
        var tKind = String(rows[i][3] === null ? '' : rows[i][3]);
        var v = num(rows[i][4]);
        if (!sName || !tName) { continue; }
        if (v === null) { v = 0; }
        if (v > vmax) { vmax = v; }
        var sid = touch(sName, sKind, v), tid = touch(tName, tKind, v);
        // Optional: what to say about THIS edge, and how loudly. edge_label
        // is drawn on the edge and in its tooltip ("tcp/5432 · 120 sessions"
        // on a route). edge_class colours the line: "exploitable" is a jump
        // that lands on software with a known-exploited or high-EPSS finding
        // open, which is the one kind of edge on a route page an attacker
        // could take rather than merely traverse; "critical" is a jump onto
        // a service whose worst finding is P0 or P1; anything else keeps the
        // quiet default. Nothing here changes what a route IS: a permitted
        // flow that happened. It changes what the reader is told about it.
        var eLabel = rows[i].length > 5 && rows[i][5] !== null && rows[i][5] !== undefined ? String(rows[i][5]) : '';
        var eClass = rows[i].length > 6 && rows[i][6] !== null && rows[i][6] !== undefined ? String(rows[i][6]).toLowerCase() : '';
        // Optional, column 7: a mark on the TARGET node. "reach" is a host an
        // attacker can get to from an entry point on open CVEs alone, every
        // jump on the way being CVE-enabled. It is drawn as a red ring so the
        // CVE-only frontier can be read off the graph without tracing edges.
        var tMark = rows[i].length > 7 && rows[i][7] !== null && rows[i][7] !== undefined ? String(rows[i][7]).toLowerCase() : '';
        if (tMark) { nodes[tid].mark = tMark; }
        // Optional, columns 8 to 10: what the tooltip says about the edge
        // beyond its label, and the point a click on the edge selects. A
        // route's edge is a jump onto one or more ports; its label names the
        // best port and the software there, the note lists every port and
        // what is open behind it, and a click selects "host · ports ..." so
        // the page can open those findings rather than the whole host's.
        var cell = function (k) {
            return rows[i].length > k && rows[i][k] !== null && rows[i][k] !== undefined ? String(rows[i][k]) : '';
        };
        links.push({ source: sid, target: tid, value: v,
                     targetKind: tKind, sourceKind: sKind,
                     rkLabel: eLabel, rkClass: eClass,
                     rkNote: cell(8), rkPoint: cell(9), rkPointKind: cell(10) });
    }

    // Lay each column out top to bottom, busiest first, then two barycentre
    // passes to pull connected nodes level with each other. Cheap, and it
    // removes most of the crossings that make a DAG unreadable.
    var byLayer = {};
    Object.keys(nodes).forEach(function (id) {
        (byLayer[nodes[id].layer] = byLayer[nodes[id].layer] || []).push(nodes[id]);
    });
    Object.keys(byLayer).forEach(function (L) {
        byLayer[L].sort(function (a, b) { return b.v - a.v; });
        byLayer[L].forEach(function (n, k) { n.y = 100 * (k + 0.5) / byLayer[L].length; });
    });
    for (var pass = 0; pass < 2; pass++) {
        Object.keys(byLayer).sort().forEach(function (L) {
            byLayer[L].forEach(function (n) {
                var ys = [], j;
                for (j = 0; j < links.length; j++) {
                    if (links[j].target === n.id && nodes[links[j].source]) {
                        ys.push(nodes[links[j].source].y);
                    } else if (links[j].source === n.id && nodes[links[j].target]) {
                        ys.push(nodes[links[j].target].y);
                    }
                }
                if (ys.length) {
                    n.y = ys.reduce(function (a, b) { return a + b; }, 0) / ys.length;
                }
            });
            byLayer[L].sort(function (a, b) { return a.y - b.y; });
            byLayer[L].forEach(function (n, k) { n.y = 100 * (k + 0.5) / byLayer[L].length; });
        });
    }

    // Label every node there is vertical room to label.
    //
    // This was a flat twelve per column, which is why the CVE column drew a
    // dozen names and a dozen anonymous dots: a dot you cannot identify is not
    // a smaller piece of information, it is none. The budget comes from the
    // geometry instead -- the plot's height divided by the space a label needs
    // -- so on a panel with room every node is named, and a column dense enough
    // to overrun it degrades in a way that can be reasoned about rather than at
    // a number someone once typed.
    //
    // ECharts' hideOverlap cannot do this job: it drops labels only after they
    // have collided, so in a tight column it discards most of them and keeps an
    // arbitrary few.
    // Pixels of height per node in the densest column. Fifteen names every
    // node in a column of fix versions; a route's nodes are bubbles up to
    // thirty pixels across with a port label on the edge beside them, so
    // the routes page asks for more through chainPitch and the panel grows
    // with the densest hop rather than packing it.
    var LABEL_PITCH = Math.max(8, num(config && config.chainPitch) || 15);
    var CHROME = 62;
    // A CVE that a dozen distributions have each patched produces a column of
    // sixty fix versions, and the panel was sized for a fraction of that. Rather
    // than drop the overflow, ask for the height the data needs: the column is
    // the answer to "which versions fix this", so a truncated one is not a
    // smaller answer, it is a misleading one.
    //
    // Capped, because a pathological CVE should not produce a page of chart. Past
    // the cap the label budget still degrades by value, which is the old
    // behaviour and the only sensible one left.
    var CHAIN_MAX_HEIGHT = Math.max(1600, LABEL_PITCH * 60);
    var densest = 0;
    Object.keys(byLayer).forEach(function (L) {
        densest = Math.max(densest, byLayer[L].length);
    });
    var wanted = Math.min(CHAIN_MAX_HEIGHT, densest * LABEL_PITCH + CHROME);
    var configured = (config && config.height ? config.height : 480);
    var effective = Math.max(configured, wanted);

    var plotHeight = Math.max(160, effective - CHROME);
    var room = Math.max(4, Math.floor(plotHeight / LABEL_PITCH));
    Object.keys(byLayer).forEach(function (L) {
        byLayer[L].slice().sort(function (a, b) { return b.v - a.v; })
            .forEach(function (n, k) { n.labelled = k < room; });
    });

    var nodeData = Object.keys(nodes).map(function (id) {
        var n = nodes[id];
        // sqrt so AREA tracks the value. A radius-proportional bubble
        // overstates a large one by its square.
        var size = vmax > 0 ? 9 + 23 * Math.sqrt(n.v / vmax) : 11;
        return {
            name: n.id,
            value: [n.layer, n.y],
            symbolSize: size,
            rkKind: n.kind,
            rkMark: n.mark || '',
            // Every label to the right of its node, including the last
            // column's -- the grid reserves margin for them, so they land in
            // clear space instead of on top of the edges feeding the node.
            label: { show: n.labelled, position: 'right' },
            itemStyle: {
                color: n.color,
                borderColor: n.mark === 'reach' ? '#dc4e41' : n.dashed ? '#f8be34' : t.axis,
                borderWidth: n.mark === 'reach' ? 3 : n.dashed ? 2 : 1,
                borderType: n.dashed ? 'dashed' : 'solid',
            },
        };
    });

    // What an edge's class means for how it is drawn. The route page grades
    // every jump by what an attacker standing at its near end would need:
    //   cve        an open finding on the listener is reachable over the
    //              network with no foothold -- solid red, this jump can be
    //              made with a CVE alone
    //   foothold   reachable over the network but it wants credentials or a
    //              user's click first -- solid amber
    //   unrated    an open finding with no CVSS vector, so nothing can be
    //              said -- dashed amber
    //   permitted  a flow the firewall allowed and nothing usable over the
    //              network open at the far end -- dashed and muted; the jump
    //              needs a zero-day or permissions
    // The older "exploitable" and "critical" classes (KEV or EPSS, and tier)
    // keep their red and amber so a dashboard still sending them draws as
    // before.
    var EDGE_STYLE = {
        cve:         { color: '#dc4e41', opacity: 0.9,  type: 'solid' },
        foothold:    { color: '#f8be34', opacity: 0.85, type: 'solid' },
        unrated:     { color: '#f8be34', opacity: 0.7,  type: 'dashed' },
        permitted:   { color: '#8fa3b5', opacity: 0.45, type: 'dashed' },
        exploitable: { color: '#dc4e41', opacity: 0.85, type: 'solid' },
        critical:    { color: '#f8be34', opacity: 0.85, type: undefined },
    };
    var linkData = links.map(function (l) {
        var es = EDGE_STYLE[l.rkClass] || { color: 'source', opacity: 0.45, type: undefined };
        return {
            source: l.source, target: l.target, value: l.value,
            targetKind: l.targetKind, sourceKind: l.sourceKind,
            // The tooltip reads these. They were built above and then left
            // behind here, which is why every edge once read "N CVEs through
            // this hop" with N being its session count.
            rkLabel: l.rkLabel, rkClass: l.rkClass,
            rkNote: l.rkNote, rkPoint: l.rkPoint, rkPointKind: l.rkPointKind,
            lineStyle: {
                width: vmax > 0 ? 1 + 2.4 * (l.value / vmax) : 1.4,
                // The class overrides the source colour: a red edge is the
                // one thing on the page that says "this jump can be taken".
                color: es.color,
                opacity: es.opacity,
                type: es.type,
            },
            // Every jump carries its label at rest, mid-edge: the protocol,
            // the port and the software listening there. A jump from an entry
            // point once showed it on hover only, for fear that the fans out
            // of an entry point cross and their labels overprint; that left
            // the first jump the one jump on the chart that did not say what
            // it lands on, and on a graph capped by "top" the fans are few
            // enough to read.
            label: (l.rkLabel && /:(host|entry)$/.test(l.sourceKind) && /:host$/.test(l.targetKind))
                ? { show: true, formatter: shorten(l.rkLabel, 30), fontSize: 9,
                    color: t.muted, position: 'middle',
                    backgroundColor: t.tooltipBg, padding: [1, 3], borderRadius: 2 }
                : undefined,
            emphasis: l.rkLabel ? { label: { show: true } } : undefined,
        };
    });

    return {
        animation: false,
        // Published for the view, which walks it on hover to light the whole
        // route through a node rather than only its immediate neighbours.
        rkChain: {
            nodes: nodeData.map(function (n) { return n.name; }),
            links: linkData.map(function (l) { return [l.source, l.target]; }),
        },
        tooltip: {
            trigger: 'item',
            confine: true,
            backgroundColor: t.tooltipBg,
            borderColor: t.axis,
            textStyle: { color: t.text, fontSize: 11 },
            padding: [4, 8],
            // Pinned to the bottom edge, tracking the pointer horizontally.
            // A tooltip that follows the pointer freely sits on top of the
            // graph, and on a five-column route it covers two columns and the
            // edges between them -- so hovering a node to find out what it is
            // hides the thing you were trying to read. The bottom strip is the
            // emptiest part of the plot and, more to the point, it is the same
            // place every time.
            position: function (point, params, dom, rect, size) {
                var x = point[0] + 14;
                var maxX = size.viewSize[0] - size.contentSize[0] - 6;
                if (x > maxX) { x = Math.max(6, point[0] - size.contentSize[0] - 14); }
                return [x, size.viewSize[1] - size.contentSize[1] - 6];
            },
            formatter: function (p) {
                var EDGE_SAYS = {
                    cve: 'a CVE can make this jump: an open finding on the listener is reachable over the network, with no credentials and no user action',
                    foothold: 'a CVE here is reachable over the network, but it needs credentials or user action first',
                    unrated: 'an open finding here has no CVSS vector, so what this jump needs cannot be said',
                    permitted: 'permitted flow only: nothing open at the far end is usable over the network, so this jump needs a zero-day or permissions',
                    exploitable: 'an open finding here is known-exploited or high-EPSS',
                    critical: 'worst open finding here is P0 or P1',
                };
                if (p.dataType === 'edge') {
                    var head = escapeHtml(chainNodeLabel(p.data.source)) + ' &#8594; ' +
                        escapeHtml(chainNodeLabel(p.data.target));
                    var says = EDGE_SAYS[p.data.rkClass] ? ' &#183; <b>' + escapeHtml(EDGE_SAYS[p.data.rkClass]) + '</b>' : '';
                    var note = p.data.rkNote ? '<br/>' + escapeHtml(p.data.rkNote) : '';
                    if (p.data.rkLabel) {
                        return head + ' &#183; ' + escapeHtml(p.data.rkLabel) + says + note;
                    }
                    // No label: say what the width IS. On a route the left-hand
                    // edges are sessions and only the edges into the findings
                    // column are CVEs; the other chains (exposure, the
                    // encyclopaedia) are CVE counts throughout.
                    var n = Number(p.data.value) || 0;
                    var unit = /:(host|port)$/.test(String(p.data.targetKind || ''))
                        ? (n === 1 ? ' session through this hop' : ' sessions through this hop')
                        : (n === 1 ? ' CVE through this hop' : ' CVEs through this hop');
                    return head + ' &#183; <b>' + n + '</b>' + unit + says;
                }
                var mark = p.data && p.data.rkMark === 'reach'
                    ? ' &#183; <b>reachable from an entry point on open CVEs alone</b>' : '';
                var grp = p.data && p.data.rkKind === 'cve-group'
                    ? ' &#183; click to list all findings for this package' : '';
                return '<b>' + escapeHtml(chainNodeLabel(p.name)) + '</b> &#183; ' +
                    escapeHtml(LAYERS[p.value[0]] || 'unclassified') + mark + grp;
            },
        },
        grid: { left: 18, right: 176, top: 46, bottom: 16, containLabel: false },
        // Read and removed by _render before the option reaches ECharts.
        rkMinHeight: effective,
        xAxis: {
            type: 'category', data: LAYERS, position: 'top', boundaryGap: true,
            axisTick: { show: false },
            axisLine: { show: false },
            splitLine: { show: true, lineStyle: { color: t.axis, type: 'dashed' } },
            axisLabel: { color: t.muted, fontSize: 11, interval: 0 },
        },
        yAxis: { type: 'value', min: 0, max: 100, show: false },
        series: [{
            type: 'graph',
            coordinateSystem: 'cartesian2d',
            xAxisIndex: 0, yAxisIndex: 0, roam: false,
            edgeSymbol: ['none', 'arrow'], edgeSymbolSize: 7,
            lineStyle: { color: 'source', opacity: 0.45, curveness: 0.08 },
            // focus: 'none' on purpose. ECharts' 'adjacency' lights one hop in
            // each direction, which on a five-column route answers the wrong
            // question -- "what touches this?" instead of "what is this on the
            // end of?". The view replaces it with the transitive closure.
            emphasis: { focus: 'none', itemStyle: { borderColor: t.text, borderWidth: 2 } },
            label: {
                show: true, color: t.text, fontSize: 10,
                formatter: function (p) { return shorten(chainNodeLabel(p.name), 34); },
            },
            labelLayout: { hideOverlap: true },
            data: nodeData,
            links: linkData,
        }],
    };
}

/* A headline uses the search's first value, including a literal zero. Never
 * coerce blanks or textual CVE results into a numeric score. Only CVSS and
 * EPSS have a fixed denominator suitable for a magnitude bar. */
function metricValue(raw, scale) {
    var text = raw == null ? '' : String(raw).trim();
    var numeric = /^-?\d+(?:\.\d+)?$/.test(text);
    var n = numeric ? Number(text) : null;
    var tone = 'plain', share = null;
    if (numeric) {
        text = n.toLocaleString(undefined, {
            minimumFractionDigits: scale === 'cvss' ? 1 : 0,
            maximumFractionDigits: 1,
        });
        if (scale === 'cvss' && n >= 0 && n <= 10) {
            tone = n >= 9 ? 'danger' : n >= 7 ? 'high' : n >= 4 ? 'warning' : 'good';
            share = n * 10;
        } else if (scale === 'feed') {
            tone = n > 30 ? 'danger' : n > 7 ? 'warning' : 'good';
        } else if (scale === 'issues') {
            tone = n > 0 ? 'danger' : 'good';
        } else if (scale === 'unknown') {
            tone = n > 0 ? 'warning' : 'good';
        } else if (scale === 'review' && n > 0) {
            tone = 'warning';
        } else if (scale === 'mitigated' && n > 0) {
            tone = 'good';
        }
    } else if (scale === 'epss' && /^\d+(\.\d+)?%$/.test(text)) {
        var pct = parseFloat(text);
        if (pct <= 100) { share = pct; }
    } else if (scale === 'kev' && /^(YES|[1-9]\d* of \d+)$/.test(text)) {
        tone = 'danger';
    }
    return { label: text || 'Unavailable', missing: !text, tone: tone, share: share };
}

var BUILDERS = {
    treemap: buildTreemap,
    donut: buildDonut,
    stackedbar: buildStackedBar,
    stackedcolumn: buildStackedColumn,
    line: buildLine,
    sankey: buildSankey,
    heatmap: buildHeatmap,
    boxplot: buildBoxplot,
    bar: buildBar,
    timeline: buildTimeline,
    schedule: buildSchedule,
    prioritymatrix: buildPriorityMatrix,
    kevbridge: buildKevBridge,
    chaingraph: buildChainGraph,
};

export default SplunkVisualizationBase.extend({

    initialize: function () {
        SplunkVisualizationBase.prototype.initialize.apply(this, arguments);
        this.el.classList.add('riskability-chart');
        this.chart = null;
        // The elements whose min-height the last render lifted, so the next
        // one can let them go before it measures the panel. See _render.
        this._grown = [];
        // The panel's height is the dashboard's to change: an editor drags
        // it, a tab opens, a print stylesheet sets it. ECharts draws into a
        // canvas sized once, so a chart drawn at 480px and then dragged to
        // 800px sat in the top of the panel until the page was reloaded.
        // Watch the element and re-measure whenever it moves.
        var self = this;
        if (typeof window !== 'undefined' && window.ResizeObserver) {
            this._ro = new window.ResizeObserver(function () {
                if (self.chart) { self.chart.resize(); }
            });
            // Observe the canvas host once mounted. Opening the data table
            // changes its height even when the Splunk panel stays fixed.
        }
        liveCharts.push(this);
    },

    getInitialDataParams: function () {
        return {
            outputMode: SplunkVisualizationBase.ROW_MAJOR_OUTPUT_MODE,
            count: ROW_CAP,
        };
    },

    /*
     * Every panel must say what it means when it has nothing to draw.
     *
     * An empty chart on a security dashboard reads as "no risk", and on this
     * app that reading is wrong often enough to be dangerous: most CVEs carry
     * no CWE, so a technique panel can be empty while the host is thoroughly
     * vulnerable. The message is rendered into the panel rather than left to
     * Splunk's grey "No results found", which says nothing about why.
     */
    _message: function (kind, title, detail) {
        this._disposeChart();
        // Built with DOM calls rather than innerHTML. These strings are
        // already escaped on the tooltip paths, but a panel that renders
        // search-derived text is not the place to rely on that being right.
        this._clear();
        var box = document.createElement('div');
        box.className = 'rk-viz-msg rk-viz-' + kind;
        var b = document.createElement('b');
        b.textContent = title;
        var span = document.createElement('span');
        span.textContent = detail;
        box.appendChild(b);
        box.appendChild(span);
        this.el.appendChild(box);
    },

    _clear: function () {
        if (this._ro) { this._ro.disconnect(); }
        while (this.el.firstChild) { this.el.removeChild(this.el.firstChild); }
    },

    _disposeChart: function () {
        if (this.chart) {
            // Without this every dashboard navigation leaks a canvas and its
            // resize handler.
            this.chart.dispose();
            this.chart = null;
        }
    },

    _renderMetric: function (data, config) {
        this._disposeChart();
        this._clear();
        var raw = data.rows[0] && data.rows[0][0];
        var metric = metricValue(raw, this._opt(config, 'metricScale'));
        var caption = this._opt(config, 'valueLabel') || '';
        var clickable = !metric.missing && this._opt(config, 'drilldown') === 'enabled';
        var value = document.createElement(clickable ? 'button' : 'strong');
        value.className = 'rk-number rk-number-' + metric.tone;
        value.textContent = metric.label;
        if (clickable) {
            value.type = 'button';
            value.setAttribute('aria-label', (this._opt(config, 'metricName') || caption || 'Value') + ', ' + metric.label);
            var self = this;
            value.addEventListener('click', function (event) {
                self._emitDrilldown('metric', data.fields, [raw], event);
            });
        }
        this.el.appendChild(value);
        var note = document.createElement('span');
        note.className = 'rk-number-note';
        note.textContent = caption;
        this.el.appendChild(note);
        if (metric.share !== null) {
            var track = document.createElement('span');
            track.className = 'rk-number-track rk-number-' + metric.tone;
            track.setAttribute('aria-hidden', 'true');
            var bar = document.createElement('span');
            bar.style.width = metric.share + '%';
            track.appendChild(bar);
            this.el.appendChild(track);
        }
    },

    updateView: function (data, config) {
        var chartType = this._opt(config, 'chartType') || 'treemap';
        var emptyText = this._opt(config, 'emptyText') ||
            'No rows matched. On this dashboard an empty panel means the ' +
            'mapping found nothing to show, not that there is no risk.';

        if (!data || !data.rows) { return; }

        // Let go of the room the last render asked for before measuring, or
        // a panel grown for fifty hosts stays that tall when the next search
        // draws five, and the floor it reads back is its own last answer.
        (this._grown || []).forEach(function (n) { n.style.minHeight = ''; });
        this._grown = [];

        this.el.classList.toggle('rk-metric', chartType === 'metric');
        if (chartType === 'metric') {
            this._data = this._config = null;
            this._renderMetric(data, config);
            return;
        }
        var builder = BUILDERS[chartType];
        if (!builder) {
            this._message('bad', 'Unknown chart type "' + chartType + '"',
                'Expected one of: ' + Object.keys(BUILDERS).join(', ') + '.');
            return;
        }

        var rows = data.rows;
        if (!rows.length) {
            this._message('warn', 'Nothing to display', emptyText);
            return;
        }

        var contract = CONTRACTS[chartType];
        var optional = OPTIONAL_TRAILING[chartType] || 0;
        var need = contract.length - optional;
        if ((data.fields || []).length < need) {
            this._message('bad', 'This panel\'s search does not match the chart',
                chartType + ' needs ' + need + ' columns (' +
                contract.slice(0, need).join(', ') + ')' +
                (optional ? ', optionally followed by ' + contract.slice(need).join(', ') + ',' : '') +
                ' but the search returned ' + (data.fields || []).length + '.');
            return;
        }

        var option;
        try {
            option = builder(rows, theme(), {
                valueLabel: this._opt(config, 'valueLabel'),
                valueUnit: this._opt(config, 'valueUnit'),
                // How this panel wants its values coloured. Absolute magnitude
                // unless it names something better. See colorMode.
                colorScale: this._opt(config, 'colorScale'),
                // Lets a panel relabel the chain's columns. See chainSchema.
                chainKinds: this._opt(config, 'chainKinds'),
                // Height per node in the chain's densest column; the panel
                // grows to fit. See LABEL_PITCH in buildChainGraph.
                chainPitch: this._opt(config, 'chainPitch'),
                // The panel's pixel height, so a builder can decide what fits
                // rather than guess at a row count. Zero while the panel is
                // still hidden, hence the fallback at the point of use.
                height: this.el.clientHeight || 0,
            });
        } catch (e) {
            this._message('bad', 'The chart could not be drawn', String(e && e.message || e));
            return;
        }

        if (!option) {
            this._message('warn', 'Nothing to display', emptyText);
            return;
        }

        this._config = config;
        this._data = data;
        // The size the reader saw. Splunk narrows the page itself when a
        // print starts, before this visualization hears of it, so the print
        // snapshot is taken at this size rather than at the narrowed one.
        if (!printMode && this.el.clientWidth > 0) {
            this._screenW = this.el.clientWidth;
            this._screenH = this.el.clientHeight;
        }
        this._render(option, rows.length >= ROW_CAP, chartType, data.fields);
    },

    _render: function (option, truncated, chartType, fields) {
        this._clear();

        // Same reasoning as the table: a chart that has been narrowed by a
        // drilldown looks exactly like a chart of a quiet fleet.
        var note = String(this._opt(this._config || {}, 'filterNote') || '').trim();
        if (note) {
            var fb = document.createElement('div');
            fb.className = 'rk-viz-filtered';
            var lab = document.createElement('b');
            lab.textContent = 'Filtered';
            fb.appendChild(lab);
            fb.appendChild(document.createTextNode(' \u00b7 ' + note));
            this.el.appendChild(fb);
        }

        var host = document.createElement('div');
        host.className = 'rk-viz-canvas';
        host.setAttribute('role', 'img');
        host.setAttribute('aria-label', chartType + ' chart with ' +
            ((this._data && this._data.rows) ? this._data.rows.length : 0) + ' data rows');

        // A builder may need more room than the panel was given. Only the chain
        // graph does today, and only when a column is denser than the panel can
        // label. Growing the host is preferred over dropping labels: the page
        // scrolls, a missing name does not come back.
        var wantHeight = option && option.rkMinHeight;
        if (option) { delete option.rkMinHeight; }
        if (wantHeight && wantHeight > 0) {
            var px = Math.round(wantHeight) + 'px';
            // A floor, not a size. The host fills the panel (height 100%) so
            // that a panel the dashboard makes taller is a taller chart, and
            // the floor keeps it from being made shorter than the data needs.
            // An inline pixel height here was why a dragged panel did not
            // redistribute until the page was reloaded: the host kept the
            // height it was born with and ECharts, told to resize, measured
            // the same box again.
            host.style.height = '100%';
            host.style.minHeight = px;
            // Growing the canvas alone is not enough. Splunk applies the panel's
            // height option to a wrapper above this element, and our own CSS
            // makes the chart height:100% of it, so a taller canvas is simply
            // clipped by an ancestor that was never told about it.
            //
            // Walk up and lift the constraint. Bounded, and it stops at the
            // panel body rather than continuing into the dashboard, because the
            // panel is the thing that should grow. min-height rather than
            // height, so nothing is ever made shorter than Splunk intended;
            // the framework's own inline heights are left alone, since
            // min-height wins over height on the same element.
            var node = this.el;
            for (var up = 0; node && up < 6; up++) {
                // Allow space for the keyboard-accessible data toolbar.
                node.style.minHeight = (Math.round(wantHeight) + 44) + 'px';
                this._grown.push(node);
                var cls = ' ' + (node.className || '') + ' ';
                if (cls.indexOf('panel-body') > -1 || cls.indexOf('dashboard-cell') > -1) {
                    break;
                }
                node = node.parentElement;
            }
        }

        if (truncated) {
            // Splunk truncates silently. A chart drawn from the first 10,000
            // rows of a larger result set looks exactly as authoritative as a
            // complete one, so say so on the panel rather than in a log.
            var warn = document.createElement('div');
            warn.className = 'rk-viz-truncated';
            warn.textContent =
                'Showing the first ' + ROW_CAP.toLocaleString() + ' rows. The ' +
                'search returned at least this many, so this chart is ' +
                'incomplete - aggregate further in the search.';
            this.el.appendChild(warn);
        }

        this.el.appendChild(host);
        if (this._ro) { this._ro.observe(host); }

        try {
            this.chart = echarts.init(host, null, { renderer: 'canvas' });
        } catch (e) {
            this._message('bad', 'The chart library failed to start', String(e && e.message || e));
            return;
        }
        // notMerge, or a previous series survives a token change and two
        // filters are drawn on top of each other.
        //
        // Guarded for the same reason init is. A chart type that asks for an
        // ECharts component this tree shaken build does not register throws
        // here, and Splunk replaces the whole panel with "Error rendering",
        // which names neither the chart nor the cause.
        // Kept for the print stand-in, which draws the same option again as
        // vector SVG.
        // Match the surrounding Splunk typography in canvas and SVG output.
        option.textStyle = Object.assign({
            fontFamily: window.getComputedStyle(this.el).fontFamily,
        }, option.textStyle);
        this._lastOption = option;
        try {
            this.chart.setOption(option, { notMerge: true });
        } catch (e) {
            this._message('bad', 'The ' + chartType + ' chart could not be drawn',
                String((e && e.message) || e));
            return;
        }

        // Before the drilldown check: hovering must work on a panel whose
        // drilldown is switched off.
        if (chartType === 'chaingraph') { this._wireChainHover(option); }

        var self = this;
        var drillable = String(this._opt(this._config || {}, 'drilldown') || 'enabled') !== 'disabled';
        // Keyboard- and screen-reader-accessible equivalent table & actions.
        // Rendered outside the canvas so keyboard users and screen readers can
        // inspect every data point and trigger the exact same drilldowns
        // without relying on canvas clicks.
        this._renderAccessibleTable(chartType, fields, (this._data && this._data.rows) || [], option, drillable);

        if (!drillable) {
            return;
        }
        this.chart.on('click', function (params) {
            var values = [];
            if ((chartType === 'heatmap' || chartType === 'prioritymatrix') &&
                    params.value) {
                var opt = self.chart.getOption();
                values = [
                    (opt.xAxis[0].data || [])[params.value[0]],
                    (opt.yAxis[0].data || [])[params.value[1]],
                ];
            } else if (chartType === 'kevbridge' && params.value) {
                var kopt = self.chart.getOption();
                values = [
                    (kopt.yAxis[0].data || [])[params.value[1]],
                    (kopt.xAxis[0].data || [])[params.value[0]],
                ];
            } else if (chartType === 'chaingraph') {
                values = params.dataType === 'edge'
                    ? (params.data.rkPoint
                        ? [params.data.rkPoint, params.data.rkPointKind || params.data.targetKind]
                        : [chainNodeLabel(params.data.target), params.data.targetKind])
                    : [chainNodeLabel(params.name), params.data && params.data.rkKind];
            } else if (chartType === 'sankey') {
                values = params.dataType === 'edge'
                    ? [params.data.source, params.data.target]
                    : [params.name];
            } else if ((CLICK_FIELDS[chartType] || []).length > 1) {
                values = [params.name, params.seriesName];
            } else {
                values = [params.name];
            }

            self._emitDrilldown(chartType, fields, values, params.event && params.event.event);
        });
    },

    _emitDrilldown: function (chartType, fields, values, domEvent) {
        var names = (CLICK_FIELDS[chartType] || []);
        var payload = {};
        names.forEach(function (slot, i) {
            var col = (chartType === 'chaingraph' || !(fields && fields[i]))
                ? slot : fields[i].name;
            if (values[i] === undefined) { return; }
            payload[col] = values[i];
            payload['row.' + col] = values[i];
        });
        payload['click.name'] = chartType === 'chaingraph' ? 'node'
            : ((fields && fields[0]) ? fields[0].name : 'label');
        payload['click.value'] = values[0];
        payload.name = payload['click.name'];
        payload.value = payload['click.value'];

        this.drilldown({
            action: SplunkVisualizationBase.FIELD_VALUE_DRILLDOWN,
            data: payload,
        }, domEvent);
    },

    /* Build a collapsible keyboard-accessible data table & action list for any
     * chart. Every actionable item invokes _emitDrilldown with the exact same
     * values a canvas click would produce, so keyboard-only and screen-reader
     * users have full parity with pointer users. */
    _renderAccessibleTable: function (chartType, fields, rows, option, drillable) {
        var self = this;
        var items = [];
        var headers = [];
        var cap = 200;
        var i;

        if (chartType === 'chaingraph' && option && option.series && option.series[0]) {
            headers = ['Item', 'Kind'];
            var s0 = option.series[0];
            var seenNode = {};
            (s0.data || []).forEach(function (n) {
                var lbl = chainNodeLabel(n.name);
                var key = (n.rkKind || '') + '|' + lbl;
                if (seenNode[key]) { return; }
                seenNode[key] = true;
                items.push({ cells: [lbl, n.rkKind || 'node'], values: [lbl, n.rkKind || ''] });
            });
            (s0.links || []).forEach(function (l) {
                if (l.rkPoint) {
                    items.push({
                        cells: [l.rkPoint, l.rkPointKind || l.targetKind || 'port'],
                        values: [l.rkPoint, l.rkPointKind || l.targetKind || ''],
                    });
                }
            });
        } else {
            headers = (fields || []).map(function (f) { return f.name; });
            var nClick = (CLICK_FIELDS[chartType] || []).length;
            for (i = 0; i < rows.length; i++) {
                var r = rows[i];
                if (!r || !r.length) { continue; }
                var vals;
                if (chartType === 'heatmap' || chartType === 'prioritymatrix' || chartType === 'kevbridge') {
                    if (num(r[2]) === 0) { continue; }
                    vals = [String(r[0] === null ? '' : r[0]), String(r[1] === null ? '' : r[1])];
                } else if (chartType === 'sankey' || nClick > 1) {
                    vals = [String(r[0] === null ? '' : r[0]), String(r[1] === null ? '' : r[1])];
                } else {
                    vals = [String(r[0] === null ? '' : r[0])];
                }
                items.push({
                    cells: r.map(function (c) { return c === null || c === undefined ? '' : String(c); }),
                    values: vals,
                });
            }
        }

        if (!items.length) { return; }

        var bar = document.createElement('div');
        bar.className = 'rk-viz-a11y-bar';

        var toggle = document.createElement('button');
        toggle.type = 'button';
        toggle.className = 'rk-viz-a11y-btn';
        toggle.setAttribute('aria-expanded', 'false');
        var tableId = 'rk-viz-a11y-' + Math.random().toString(36).slice(2, 9);
        toggle.setAttribute('aria-controls', tableId);
        toggle.textContent = (drillable ? 'View data & actions (' : 'View data table (') +
            items.length + ')';

        var wrap = document.createElement('div');
        wrap.id = tableId;
        wrap.className = 'rk-viz-a11y-wrap';
        wrap.hidden = true;

        var tbl = document.createElement('table');
        tbl.className = 'rk-viz-a11y-table';
        var thead = document.createElement('thead');
        var htr = document.createElement('tr');
        headers.forEach(function (h) {
            var th = document.createElement('th');
            th.scope = 'col';
            th.textContent = h;
            htr.appendChild(th);
        });
        if (drillable) {
            var ath = document.createElement('th');
            ath.scope = 'col';
            ath.textContent = 'Action';
            htr.appendChild(ath);
        }
        thead.appendChild(htr);
        tbl.appendChild(thead);

        var tbody = document.createElement('tbody');
        var shown = Math.min(items.length, cap);
        for (i = 0; i < shown; i++) {
            (function (item) {
                var tr = document.createElement('tr');
                item.cells.forEach(function (txt) {
                    var td = document.createElement('td');
                    td.textContent = txt;
                    tr.appendChild(td);
                });
                if (drillable) {
                    var atd = document.createElement('td');
                    var btn = document.createElement('button');
                    btn.type = 'button';
                    btn.className = 'rk-viz-a11y-action';
                    btn.textContent = 'Select';
                    btn.setAttribute('aria-label', 'Select ' + item.values.filter(Boolean).join(', '));
                    btn.addEventListener('click', function (ev) {
                        self._emitDrilldown(chartType, fields, item.values, ev);
                    });
                    atd.appendChild(btn);
                    tr.appendChild(atd);
                }
                tbody.appendChild(tr);
            }(items[i]));
        }
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);

        if (items.length > cap) {
            var more = document.createElement('div');
            more.className = 'rk-viz-a11y-note';
            more.textContent = 'Showing first ' + cap + ' of ' + items.length + ' items.';
            wrap.appendChild(more);
        }

        toggle.addEventListener('click', function () {
            var open = wrap.hidden;
            wrap.hidden = !open;
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        });

        bar.appendChild(toggle);
        this.el.appendChild(bar);
        this.el.appendChild(wrap);
    },

    /* Light the whole route through whatever the pointer is on.
     *
     * ECharts' own emphasis.focus for a graph series offers 'adjacency', which
     * lights one hop in each direction. On a five-column route that answers the
     * wrong question: hovering a package tells you which process holds it and
     * which CVEs it carries, but not which port lets the world in, which is the
     * thing the reader came to find out. ('trajectory', which does walk the
     * whole path, exists only for sankey.)
     *
     * So: walk every edge upstream and every edge downstream from the hovered
     * node, and dim everything that is not on one of those paths. Because the
     * lit set is a path rather than a neighbourhood, a node's labels are worth
     * showing even when the layout had no room to label it, so hovering also
     * reveals the names of nodes the label budget skipped.
     *
     * Cost is a breadth-first walk over a graph capped at 160 edges, on
     * mouseover, with animation off. Nothing here needs to be clever.
     */
    _wireChainHover: function (option) {
        var chain = option && option.rkChain;
        var series = option && option.series && option.series[0];
        if (!chain || !series || !series.data) { return; }

        var self = this;
        var baseNodes = series.data, baseLinks = series.links || [];
        var out = {}, inn = {};
        chain.links.forEach(function (l, i) {
            (out[l[0]] = out[l[0]] || []).push(i);
            (inn[l[1]] = inn[l[1]] || []).push(i);
        });

        function merge(a, b) {
            var o = {}, k;
            for (k in a) { if (Object.prototype.hasOwnProperty.call(a, k)) { o[k] = a[k]; } }
            for (k in b) { if (Object.prototype.hasOwnProperty.call(b, k)) { o[k] = b[k]; } }
            return o;
        }

        // Breadth-first in one direction, recording the edges it crosses --
        // those edges ARE the path, so they are what gets lit.
        function spread(seed, edgeMap, farEnd, nodes, edges) {
            var queue = [], seen = {}, i;
            for (i = 0; i < seed.length; i++) {
                if (seen[seed[i]]) { continue; }
                seen[seed[i]] = 1; nodes[seed[i]] = 1; queue.push(seed[i]);
            }
            while (queue.length) {
                var cur = queue.shift();
                var es = edgeMap[cur] || [];
                for (i = 0; i < es.length; i++) {
                    edges[es[i]] = 1;
                    var nxt = farEnd(chain.links[es[i]]);
                    if (!seen[nxt]) { seen[nxt] = 1; nodes[nxt] = 1; queue.push(nxt); }
                }
            }
        }

        var DIM_NODE = 0.12, DIM_EDGE = 0.04;

        function apply(nodes, edges) {
            var nd = baseNodes, ld = baseLinks;
            if (nodes) {
                nd = baseNodes.map(function (n) {
                    var on = !!nodes[n.name];
                    return merge(n, {
                        itemStyle: merge(n.itemStyle, { opacity: on ? 1 : DIM_NODE }),
                        label: merge(n.label, { show: on, opacity: on ? 1 : 0 }),
                    });
                });
                ld = baseLinks.map(function (l, i) {
                    var on = !!edges[i];
                    return merge(l, {
                        lineStyle: merge(l.lineStyle, {
                            opacity: on ? 0.95 : DIM_EDGE,
                            width: on ? ((l.lineStyle && l.lineStyle.width) || 1.4) + 1.2
                                      : (l.lineStyle && l.lineStyle.width) || 1.4,
                        }),
                    });
                });
            }
            try {
                self.chart.setOption({ series: [{ data: nd, links: ld }] });
            } catch (e) { /* torn down mid-hover */ }
        }

        var lit = null;

        function light(seed, key) {
            if (key === lit) { return; }
            lit = key;
            var nodes = {}, edges = {};
            spread(seed, out, function (l) { return l[1]; }, nodes, edges);
            spread(seed, inn, function (l) { return l[0]; }, nodes, edges);
            apply(nodes, edges);
        }

        function restore() {
            if (lit === null) { return; }
            lit = null;
            apply(null, null);
        }

        // Deliberately no mouseout handler.
        //
        // Applying the highlight redraws the series, which disposes the very
        // element the pointer is over; zrender then reports a mouseout that
        // nothing distinguishes from the pointer actually leaving. Restoring on
        // it undoes the highlight a few milliseconds after drawing it, and the
        // panel looks inert -- which is exactly how this behaved until the
        // handler came out.
        //
        // So the route stays lit until the pointer lands on something else or
        // leaves the chart entirely. Both of those are unambiguous, neither can
        // be produced by our own redraw, and a route that stays put while you
        // read it is better than one that vanishes when you look away from the
        // node to follow the line.
        this.chart.on('mouseover', function (ev) {
            if (ev.dataType === 'edge' && ev.data) {
                light([ev.data.source, ev.data.target],
                      'e:' + ev.data.source + '>' + ev.data.target);
            } else if (ev.name) {
                light([ev.name], 'n:' + ev.name);
            }
        });
        this.chart.on('globalout', restore);

        // Releasing over empty canvas needs a live hit test rather than an
        // event: zrender's own mouseout cannot be told apart from the one our
        // redraw causes, but asking "is anything under the pointer right now"
        // has no such ambiguity. Guarded because findHover is not part of the
        // published API, and the panel is still usable without it - the route
        // simply stays lit until the pointer leaves.
        try {
            var zr = this.chart.getZr();
            if (zr && zr.handler && typeof zr.handler.findHover === 'function') {
                zr.on('mousemove', function (e) {
                    var h = zr.handler.findHover(e.offsetX, e.offsetY);
                    if (!h || !h.target) { restore(); }
                });
            }
        } catch (e) { /* older zrender: globalout still restores */ }
    },

    _opt: function (config, name) {
        return config['display.visualizations.custom.riskability.riskability_chart.' + name];
    },

    reflow: function () {
        // Panels can be initialised while hidden (a collapsed row, a tab that
        // is not open yet), where the element measures 0x0 and ECharts draws
        // nothing until told to resize.
        if (this.chart) { this.chart.resize(); }
    },

    // See setPrintMode. Re-render in the light palette, then stand a PNG of
    // the result in front of the canvas for the duration of the print.
    _printSnapshot: function () {
        if (!this._data || !this._config) { return; }
        this.updateView(this._data, this._config);
        if (!this.chart) { return; }
        var host = this.chart.getDom();
        // Render at the size the reader saw, whatever the container is by
        // now: Splunk's own beforeprint handler has already narrowed the page,
        // and a chart drawn at that width prints with its labels colliding.
        // A page may shape the capture through two custom properties on this
        // element: --rk-print-width, the width in px to draw at, so the
        // chart's own text lands on paper near its natural size instead of
        // being scaled down from a wide screen; and --rk-print-aspect, the
        // height as a fraction of that width, so a chart sheet is filled
        // rather than striped. Without them the capture is the screen size.
        if (this._screenW) {
            var w = this._screenW;
            var h = this._screenH || this.chart.getHeight();
            var wantW = 0, aspect = 0;
            try {
                var cs = window.getComputedStyle(this.el);
                wantW = parseFloat(cs.getPropertyValue('--rk-print-width')) || 0;
                aspect = parseFloat(cs.getPropertyValue('--rk-print-aspect')) || 0;
            } catch (e) { wantW = 0; aspect = 0; }
            if (wantW > 0) { w = Math.min(w, Math.round(wantW)); }
            if (aspect > 0) { h = Math.round(w * aspect); }
            this.chart.resize({ width: w, height: h });
        }
        // The stand-in is vector SVG when the chart can be drawn that way:
        // the same option rendered again by ECharts' SVG renderer, off
        // screen, so the print is sharp at any size. Otherwise a canvas
        // copied synchronously from the chart's own canvas. Never an <img> of
        // a data URL except as the last resort: Safari prints before it has
        // decoded an image whose source was set inside beforeprint, and
        // prints a zero-height gap where the chart should be.
        //
        // The stand-in is sized by the page: width is the column, or less
        // when --rk-print-h (a height, set by the page's print stylesheet)
        // asks for a shorter box, and the aspect is the drawing's own. It
        // stands beside the chart's element, which is hidden, inside this
        // visualization's element: ECharts owns everything inside its own
        // element and rebuilds it on the next resize.
        var snap = null;
        var w = this.chart.getWidth();
        var h = this.chart.getHeight();
        try {
            if (this._lastOption) {
                var tmp = echarts.init(null, null, { renderer: 'svg', ssr: true, width: w, height: h });
                tmp.setOption(this._lastOption, { notMerge: true });
                var svg = tmp.renderToSVGString();
                tmp.dispose();
                if (svg && svg.indexOf('<svg') === 0) {
                    snap = document.createElement('div');
                    snap.innerHTML = svg;
                    var node = snap.firstElementChild;
                    if (!node.getAttribute('viewBox')) { node.setAttribute('viewBox', '0 0 ' + w + ' ' + h); }
                    node.setAttribute('width', '100%');
                    node.setAttribute('height', '100%');
                    node.style.display = 'block';
                }
            }
        } catch (e) { snap = null; }
        if (!snap) {
            var opts = { pixelRatio: 3, backgroundColor: '#ffffff' };
            try {
                if (typeof this.chart.renderToCanvas === 'function') { snap = this.chart.renderToCanvas(opts); }
                else if (typeof this.chart.getRenderedCanvas === 'function') { snap = this.chart.getRenderedCanvas(opts); }
            } catch (e2) { snap = null; }
            if (!snap) {
                snap = document.createElement('img');
                snap.alt = '';
                snap.src = this.chart.getDataURL(opts);
            }
        }
        snap.className = 'rk-print-snapshot';
        // ECharts hands a canvas over positioned absolute, which takes it out
        // of flow: the wrapper collapses to nothing and clips it.
        snap.style.cssText = 'display:block;position:static;left:auto;top:auto;height:auto;'
            + 'aspect-ratio:' + w + ' / ' + h + ';'
            + 'width:min(100%, calc(var(--rk-print-h, 9999px) * ' + (w / h).toFixed(4) + '));';
        host.style.display = 'none';
        host.parentNode.insertBefore(snap, host);
        var img = snap;
        this._printImg = img;
    },

    _printRestore: function () {
        if (this._printImg && this._printImg.parentNode) {
            this._printImg.parentNode.removeChild(this._printImg);
        }
        this._printImg = null;
        if (this.chart) { this.chart.getDom().style.display = ''; }
        if (this._data && this._config) { this.updateView(this._data, this._config); }
        if (this.chart) { this.chart.resize(); }
    },

    remove: function () {
        var at = liveCharts.indexOf(this);
        if (at >= 0) { liveCharts.splice(at, 1); }
        if (this._ro) { this._ro.disconnect(); this._ro = null; }
        this._disposeChart();
    },
});
