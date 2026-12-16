/*
 * Riskability grid -- a Tabulator-backed table.
 *
 * A SEPARATE visualization module from riskability_chart, deliberately. They
 * share nothing at runtime, and folding a grid into the chart bundle would make
 * every treemap panel download Tabulator it never uses.
 *
 * This exists for one thing the native Splunk table cannot do: filter per
 * column, in the browser, without re-running the search. That is genuinely
 * useful on Findings, where a few thousand rows are triaged by eye.
 *
 * It is also strictly worse than the native table in ways that matter, and the
 * panel says so rather than hiding it:
 *
 *   - Filtering here narrows what is DISPLAYED. It does not narrow the search,
 *     so it cannot reach rows the search did not return, and it does not update
 *     any other panel on the dashboard.
 *   - Splunk caps the rows handed to a visualization. A filter applied to a
 *     truncated result set looks exactly as authoritative as one applied to the
 *     whole, so truncation is stated on the panel, loudly.
 *   - Splunk's PDF/print export cannot render custom visualizations at all.
 *
 * Where those matter more than per-column filtering, the native <table> is the
 * better panel and should be kept.
 */
import { Tabulator, SortModule, FilterModule, FormatModule, EditModule,
         ResizeColumnsModule, PageModule, DownloadModule, MenuModule,
         TooltipModule, InteractionModule, SelectRowModule } from 'tabulator-tables';

import SplunkVisualizationBase from 'api/SplunkVisualizationBase';
import vizUtils from 'api/SplunkVisualizationUtils';

// InteractionModule is what emits cellClick/rowClick. Without it Tabulator
// still renders and filters perfectly, and on('cellClick') simply never fires
// -- no error, no warning, just a table where clicking does nothing. That is
// how the drilldown appeared to be a Splunk problem when it was a missing
// module here.
Tabulator.registerModule([
    SortModule, FilterModule, FormatModule, EditModule, ResizeColumnsModule,
    PageModule, DownloadModule, MenuModule, TooltipModule, InteractionModule,
    SelectRowModule,
]);

var ROW_CAP = 10000;

/* A floor under fitColumns, so a table with many columns is not squeezed into
 * unreadable slivers. On Findings scrolling really is the right answer, and
 * this is what forces it.
 *
 * It is a RANGE rather than one number, because a floor is a minimum that
 * fitColumns obeys even when obeying it pushes the table past the box it sits
 * in. Five columns at 90px is 450px; a half-width Splunk panel is about 438px
 * of usable width once the vertical scrollbar is out of it, and Splunk stops
 * narrowing panels below that however small the window gets. The table then
 * overflowed by twelve pixels and grew a horizontal scrollbar under columns
 * that visibly fit, scrolling twelve pixels of nothing. That is what the
 * Coverage grid was doing at any window under about 1000px wide -- which
 * includes a 1440px screen at 150% browser zoom, so it was not an exotic case.
 *
 * So the floor is the preferred width, relaxed as far as MIN but no further,
 * to whatever an equal share of the width actually available comes to. A table
 * with few enough columns to fit is always allowed to fit; one with genuinely
 * too many still scrolls, with columns no narrower than MIN. */
var PREF_COL_WIDTH = 90;
var MIN_COL_WIDTH = 80;

/* A table that overflows its box by less than this is not a table that needs
 * scrolling; it is a rounding remainder.
 *
 * fitColumns divides the holder's width among the columns and rounds each one.
 * At an integer zoom on an even container the remainder is zero and nothing is
 * wrong. At 125% zoom, or on a container whose width is fractional because a
 * flexbox divided an odd number of pixels, the rounded column widths can sum to
 * a pixel or three more than the box they sit in -- and a browser answers three
 * pixels of overflow with a full-height scrollbar, the same one it would draw
 * for three hundred. The user sees a scrollbar under a table that plainly fits
 * and reasonably concludes the app is broken.
 *
 * There is no CSS for "no bar under four pixels", so the remainder is taken off
 * the widest column after the layout settles. Sixteen pixels is the ceiling
 * because that is about a scrollbar's width: anything wider is a table that
 * genuinely does not fit, and those must keep their scrollbar. */
var HAIRLINE_OVERFLOW = 16;

/* The width a column needs to show its widest value whole, measured in the
 * table's font on a canvas rather than guessed from character counts: "P0" and
 * "mitigate" are both short and differ by a factor of three. The header counts
 * too, since a title wider than every value would otherwise be the thing that
 * wraps. Padding covers the cell's own, the sort arrow and the filter menu
 * glyph; the cap stops a stray long value in a "short" column from taking the
 * whole table, which is the reader's cue that the column was mis-declared. */
var _measureCtx = null;
function contentWidth(rows, i, title) {
    if (!_measureCtx) {
        var c = document.createElement('canvas');
        _measureCtx = c.getContext('2d');
    }
    var font = '';
    try {
        var probe = document.querySelector('.tabulator .tabulator-cell') ||
                    document.querySelector('.rk-grid-host') || document.body;
        var cs = window.getComputedStyle(probe);
        font = cs.fontWeight + ' ' + cs.fontSize + ' ' + cs.fontFamily;
    } catch (e) { font = '12px sans-serif'; }
    _measureCtx.font = font;
    var widest = _measureCtx.measureText(String(title)).width + 26;   // sort + menu glyphs
    for (var r = 0; r < rows.length; r++) {
        var v = rows[r][i];
        if (v === null || v === undefined) { continue; }
        var w = _measureCtx.measureText(String(v)).width;
        if (w > widest) { widest = w; }
    }
    return Math.min(360, Math.ceil(widest) + 22);   // 22: cell padding both sides
}

function columnFloor(available, count) {
    if (!available || available < 0 || !count) { return PREF_COL_WIDTH; }
    return Math.max(MIN_COL_WIDTH,
                    Math.min(PREF_COL_WIDTH, Math.floor(available / count)));
}

/* The same semantic colours the charts use, so a "high" is the same red
 * wherever it appears. Keyed on the VALUE, not the column, because the same
 * words carry the same meaning in confidence, severity and status columns. */
/* Advisory identifiers this app can resolve, which is not only CVEs.
 *
 * Plenty of real vulnerabilities never get a CVE. OSV keys those on whatever the
 * publishing source calls them, and the encyclopaedia is keyed the same way, so
 * GHSA-537c-gmf6-5ccf resolves there exactly as a CVE does. Only CVE-shaped ids
 * were linked, so 262 open findings on this fleet rendered as dead grey text
 * beside blue neighbours, looking like a rendering fault rather than a
 * vulnerability without a CVE number.
 *
 * An explicit list of prefixes rather than a shape, and that is deliberate. The
 * grid linkifies by VALUE rather than by column, so a shape rule has to survive
 * every other column: CWE-22 in the weakness column would become a dead link,
 * and a Debian version like 3.0.13-0ubuntu3.4 is hyphenated too. A missing link
 * is a smaller failure than a confident one that goes nowhere, so anything not
 * listed here stays plain text. Prefixes taken from the feed itself. */
var ADVISORY_RE = new RegExp(
    '^(?:CVE|GHSA|USN|DSA|DLA|DTSA|RUSTSEC|PYSEC|GO|OSV|MAL|DRUPAL' +
    '|RHSA|RHBA|RHEA|ALSA|ALBA|ALEA|RLSA|SUSE-SU|openSUSE-SU)' +
    '-[A-Za-z0-9][A-Za-z0-9.:_-]*$');

// Built relative to the app root, which is what makes this survive a reverse
// proxy or a root_endpoint prefix. An absolute /en-US/... path would escape the
// prefix and 404 for anybody not reaching Splunk on its bare hostname.
/* The encyclopaedia view lives in this app, so a link has to name the app.
 * Reading the name out of the current URL instead of hardcoding it is what
 * lets the app work behind a reverse proxy prefix, such as the portal serving
 * it under /share/<token>/, and what lets the app directory be renamed at
 * install time. Both are invisible from in here.
 *
 * Anchor on the /app/<app> segment rather than chopping the last segment off.
 * Chopping assumed the URL always ends in a view name, so a trailing slash
 * made the view name itself the base and produced a 404. */
function appViewHref(tail) {
    var path = window.location.pathname;
    var m = path.match(/^(.*\/app\/[^/]+)(?:\/|$)/);
    if (m) { return m[1] + tail; }
    return path.replace(/\/+$/, '') + tail;
}

function isVerifiedAdvisory(id) {
    return ADVISORY_RE.test(String(id === null || id === undefined ? '' : id).trim());
}

function isSingleHostname(v) {
    var s = String(v === null || v === undefined ? '' : v).trim();
    if (!s || s === '__fleet__' || s === '__meta') { return false; }
    return !/[\s,;()]/.test(s);
}

function cveHref(id) {
    // Not uppercased. A CVE id is case insensitive but GHSA-537c-gmf6-5ccf is
    // not: the encyclopaedia matches the feed's own key, and upper-casing it
    // turned every non-CVE link into a page with nothing on it.
    return appViewHref('/riskability_cve?form.cve_tok=' + encodeURIComponent(id));
}

function cveFindingsHref(id) {
    return appViewHref('/riskability_findings?form.cve_tok=' + encodeURIComponent(id) +
        '&form.confidence_tok=*&form.host_tok=*&form.package_tok=*&form.path_tok=*' +
        '&form.scope_tok=all&form.accepted_tok=hide');
}

function hostDetailHref(host) {
    return appViewHref('/riskability_host?form.hostname=' + encodeURIComponent(host) +
        '&form.conf_tok=high');
}

/* Evidence-strength palette for Confidence. Kept distinct from severity colours
   so "high" confidence (strong package-record match) does not look like "high"
   vulnerability severity. */
var CONFIDENCE_COLOR = {
    high: '#4a9fd8',
    low: '#8f9aa6',
    informational: '#6d7a88',
};

var VALUE_COLOR = {
    critical: '#ff7066', high: '#ffa569',
    medium: '#f8be34', moderate: '#f8be34',
    low: '#708794',
    informational: '#5c6773', unrated: '#5c6773', unknown: '#f8be34',
    open: '#ff948b', mitigated: '#71d5ae', removed: '#708794',
    yes: '#ff948b', true: '#ff948b',
    // Deliberately not a severity colour. An accepted risk is not less severe
    // than it was -- somebody decided to carry it -- so it reads as a state
    // somebody put it in rather than as a level on the same scale.
    accepted: '#c98a2e',
};

/* Columns whose values are worth colouring. Matched case-insensitively against
 * the column title, so it survives the SPL renaming its headers. */
var COLOURED = ['confidence', 'severity', 'kev', 'status', 'authority', 'accepted',
                'reason', 'state'];

function isColoured(title) {
    var t = String(title || '').toLowerCase();
    for (var i = 0; i < COLOURED.length; i++) {
        if (t.indexOf(COLOURED[i]) !== -1) { return true; }
    }
    return false;
}

/* Numeric-looking columns should sort numerically, or "9" lands after "10".
 * Decided from the data rather than the header, because the SPL renames
 * headers for humans and the names are not a contract. */
function looksNumeric(rows, index) {
    var seen = 0;
    for (var i = 0; i < rows.length && seen < 25; i++) {
        var v = rows[i][index];
        if (v === null || v === undefined || v === '') { continue; }
        seen++;
        if (isNaN(Number(v))) { return false; }
    }
    return seen > 0;
}

/* A select filter is far quicker to use than free text, but only while the
 * list is short enough to scan. Above that it becomes a scrolling menu that is
 * worse than typing. */
/* Dates read as text and sort as text, which is exactly why they must not become
 * a select. A dropdown of timestamps is a list of every distinct instant in the
 * result: useless to scan, and it silently answers "show me one moment" when
 * what anybody wants from a date column is a range.
 *
 * Recognised on the shapes this app actually emits, which is ISO first because
 * every date written here comes from strftime with %Y-%m-%d. */
var DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?$/;

function looksDateLike(rows, index) {
    var seen = 0, hits = 0;
    for (var i = 0; i < rows.length && seen < 40; i++) {
        var v = rows[i][index];
        if (v === null || v === undefined || v === '') { continue; }
        seen++;
        if (DATE_RE.test(String(v).trim())) { hits++; }
    }
    return seen > 0 && hits === seen;
}

/* A path, a version, or a value that is mostly unique down the column is an
 * identifier rather than an enumeration, and an identifier belongs in a text
 * box. The old rule offered a select for anything under 25 distinct values,
 * which meant the same column was a dropdown on a small result and a text box
 * on a large one: the control changed shape with the data rather than with the
 * kind of thing in it. */
/* Some columns are identities whatever their shape. A fleet of four hosts has
 * four hostnames, which looks exactly like an enumeration and is not one: the
 * same column on a real fleet has thousands, so the control would change from a
 * picker to a text box purely because the fleet grew. A name, a package, a path
 * or a version is something you type part of, never something you choose from a
 * list that happens to be short today. */
var IDENT_TITLE_RE =
    /(^|\b)(host|hostname|machine|package|name|path|file|found at|installed|fixed in|cve|key|id|image|container|executable|process|version|digest|build)(\b|$)/i;

function titleIsIdentity(title) {
    return IDENT_TITLE_RE.test(String(title || ''));
}

function looksIdentifier(rows, index, distinct) {
    var seen = 0, longish = 0, pathy = 0, versiony = 0;
    for (var i = 0; i < rows.length && seen < 40; i++) {
        var v = rows[i][index];
        if (v === null || v === undefined || v === '') { continue; }
        v = String(v); seen++;
        if (v.length > 28) { longish++; }
        if (v.indexOf('/') >= 0 || v.indexOf('\\') >= 0) { pathy++; }
        if (/^\d+(\.\d+)+/.test(v)) { versiony++; }
    }
    if (!seen) { return false; }
    if (pathy === seen || versiony === seen || longish > seen / 2) { return true; }
    // Mostly distinct down the column: a name, not a category.
    return distinct && rows.length >= 8 && distinct.length > rows.length * 0.5;
}

/* Free text on a date column, with the comparisons a date column is actually
 * asked for. No calendar popup: this app ships no date widget and cannot fetch
 * one, and two inputs for a range in a header cell is worse than typing. The
 * placeholder states the grammar so it does not have to be guessed.
 *
 *   2026-08-28              that day
 *   since 2026-08-01        on or after, same as >=
 *   >2026-08-01             strictly after that day, so the day itself is out
 *   before 2026-08-01       strictly before, same as <
 *   <=2026-08-01            through the end of that day
 *   2026-08-01..2026-08-28  between, both ends included
 *   2026-08-01..            open ended, everything from that day on

 * ">" is strict and "since" is inclusive on purpose, the way the operators
 * read. The tooltip offers "since" so nobody has to guess which one ">" is.
 */
function dateFilter(term, value) {
    if (term === null || term === undefined) { return true; }
    term = String(term).trim();
    if (!term) { return true; }
    var v = String(value === null || value === undefined ? '' : value).trim();
    if (!v) { return false; }

    // One open end is still a range: "2026-08-01.." and "..2026-08-15". The
    // guard used to demand both ends, so an open ended range fell through to
    // the substring test, which no date can contain, and the table went empty
    // with nothing to explain why.
    var m = term.match(/^(.*?)\s*\.\.\s*(.*)$/);
    if (m && (m[1] || m[2])) {
        return (!m[1] || v >= m[1]) && (!m[2] || v <= m[2] + '\uffff');
    }

    m = term.match(/^(?:since|from|>=)\s*(.+)$/i);
    if (m) { return v >= m[1].trim(); }
    m = term.match(/^>\s*(.+)$/);
    if (m) { return v > m[1].trim() + '\uffff'; }

    // <= before <, or the < branch eats the equals sign and compares against
    // "=2026-08-15", which every digit sorts below, so everything matches.
    m = term.match(/^<=\s*(.+)$/);
    if (m) { return v <= m[1].trim() + '\uffff'; }
    m = term.match(/^(?:before|until|<)\s*(.+)$/i);
    if (m) { return v < m[1].trim(); }

    return v.indexOf(term) === 0 || v.indexOf(term) >= 0;
}

function distinctValues(rows, index, limit) {
    var seen = {}, out = [];
    for (var i = 0; i < rows.length; i++) {
        var v = rows[i][index];
        if (v === null || v === undefined || v === '') { continue; }
        v = String(v);
        if (!(v in seen)) {
            seen[v] = true;
            out.push(v);
            if (out.length > limit) { return null; }
        }
    }
    return out.sort();
}

export default SplunkVisualizationBase.extend({

    initialize: function () {
        SplunkVisualizationBase.prototype.initialize.apply(this, arguments);
        this.el.classList.add('riskability-grid');
        this.table = null;
        this._scrolledVertically = null;
        this._observer = null;
        this._timers = [];
        this._debounce = null;
        // Width the columns were last fitted to. A settling pass that finds the
        // same number does not pay for a relayout of ten thousand rows.
        this._laidOutAt = -1;
        // Every deferred pass carries the generation it was scheduled under.
        // This viz is destroyed and rebuilt on every search, so a callback can
        // easily land on a table that is not the one it measured -- or on no
        // table at all.
        this._generation = 0;
    },

    getInitialDataParams: function () {
        return {
            outputMode: SplunkVisualizationBase.ROW_MAJOR_OUTPUT_MODE,
            count: ROW_CAP,
        };
    },

    _opt: function (config, name) {
        return config['display.visualizations.custom.riskability.riskability_grid.' + name];
    },

    _clear: function () {
        // Invalidate anything already queued BEFORE tearing the table down, so
        // a pass in flight cannot resize the table that replaces this one.
        this._generation++;
        if (this._observer) {
            try { this._observer.disconnect(); } catch (e) { /* already gone */ }
            this._observer = null;
        }
        this._timers.forEach(function (t) { clearTimeout(t); });
        this._timers = [];
        if (this._debounce) { clearTimeout(this._debounce); this._debounce = null; }
        this._laidOutAt = -1;
        if (this.table) {
            // Tabulator keeps listeners and a virtual-DOM scroll observer;
            // dropping the element alone leaks both across dashboard nav.
            try { this.table.destroy(); } catch (e) { /* already gone */ }
            this.table = null;
        }
        this._scrolledVertically = null;
        while (this.el.firstChild) { this.el.removeChild(this.el.firstChild); }
    },

    _message: function (kind, title, detail) {
        this._clear();
        var box = document.createElement('div');
        box.className = 'rk-grid-msg rk-grid-' + kind;
        var b = document.createElement('b');
        b.textContent = title;
        var span = document.createElement('span');
        span.textContent = detail;
        box.appendChild(b);
        box.appendChild(span);
        this.el.appendChild(box);
    },

    updateView: function (data, config) {
        if (!data || !data.rows || !data.fields) { return; }

        var fields = data.fields;
        var rows = data.rows;
        var emptyText = this._opt(config, 'emptyText') ||
            'No rows matched this search. On a security dashboard an empty ' +
            'table means the search found nothing, which is not the same as ' +
            'there being nothing to find.';

        // A drilldown filter is invisible from inside the table: the row count
        // changes, but nothing says why, and the reader is left inferring it
        // from data they may never have seen unfiltered. The banner says it
        // where the numbers are, not only in a chip at the top of the page.
        var note = String(this._opt(config, 'filterNote') || '').trim();

        if (!rows.length) {
            // The empty case is the one where the filter matters most. A table
            // that a drilldown emptied looks exactly like a table with nothing
            // to report, and on a vulnerability dashboard those read the same
            // and mean opposite things -- so an accumulated or unintended
            // filter gets read as "this severity is clean". Say what is applied
            // before saying there is nothing to show under it.
            this._message('warn', 'Nothing to display', note
                ? 'No rows match the filter currently applied to this panel (' + note +
                  '). Clear the filter to see everything. - ' + emptyText
                : emptyText);
            return;
        }

        this._clear();

        if (note) {
            var fb = document.createElement('div');
            fb.className = 'rk-grid-filtered';
            var lab = document.createElement('b');
            lab.textContent = 'Filtered';
            fb.appendChild(lab);
            fb.appendChild(document.createTextNode(' \u00b7 ' + note +
                ' \u00b7 this table is showing part of the data'));
            this.el.appendChild(fb);
        }

        var truncated = rows.length >= ROW_CAP;
        if (truncated) {
            var warn = document.createElement('div');
            warn.className = 'rk-grid-truncated';
            warn.textContent =
                'Showing the first ' + ROW_CAP.toLocaleString() + ' rows; the ' +
                'search returned at least this many. Column filters below apply ' +
                'only to these rows, so a filter can hide matches that exist ' +
                'beyond the cut - narrow the search itself instead.';
            this.el.appendChild(warn);
        }

        var bar = document.createElement('div');
        bar.className = 'rk-grid-bar';
        var count = document.createElement('span');
        count.className = 'rk-grid-count';
        count.setAttribute('aria-live', 'polite');
        bar.appendChild(count);

        var self = this;
        var dl = document.createElement('button');
        dl.className = 'rk-grid-btn';
        dl.type = 'button';
        // Named for what it actually does. Splunk's own export takes the whole
        // job; this takes what is loaded and filtered, which is a different
        // thing and must not be mistaken for the full result set.
        dl.textContent = 'Download shown rows (CSV)';
        dl.addEventListener('click', function () {
            if (self.table) { self.table.download('csv', 'riskability-findings.csv'); }
        });
        bar.appendChild(dl);

        var clear = document.createElement('button');
        clear.className = 'rk-grid-btn';
        clear.type = 'button';
        clear.textContent = 'Clear filters';
        clear.addEventListener('click', function () {
            if (self.table) { self.table.clearHeaderFilter(); }
        });
        bar.appendChild(clear);
        this.el.appendChild(bar);

        var host = document.createElement('div');
        host.className = 'rk-grid-host';
        this.el.appendChild(host);

        var hidden = String(this._opt(config, 'hideColumns') || '')
            .split(',').map(function (x) { return x.trim().toLowerCase(); })
            .filter(Boolean);
        var detailCols = String(this._opt(config, 'detailColumns') || '')
            .split(',').map(function (x) { return x.trim().toLowerCase(); })
            .filter(Boolean);
        var cveActionLinks = String(this._opt(config, 'cveActionLinks') || 'no') === 'yes';
        var requireVerifiedId = String(this._opt(config, 'requireVerifiedId') || 'no') === 'yes';
        var totalCountStr = String(this._opt(config, 'totalCount') || '').trim();
        var totalCountNum = totalCountStr ? Number(totalCountStr.replace(/,/g, '')) : NaN;
        var pageRangeStr = String(this._opt(config, 'pageRange') || '').trim();

        var cveFieldIdx = -1;
        var detailFieldDefs = [];
        fields.forEach(function (f, i) {
            var low = String(f.name).toLowerCase();
            if (low === 'cve' || low === 'cve_id') { cveFieldIdx = i; }
            if (detailCols.indexOf(low) !== -1) {
                detailFieldDefs.push({ title: f.name, key: 'c' + i });
            }
        });

        // The exact floor is settled once the table exists and the holder can be
        // measured (_fitColumnFloor below); this is the starting estimate, and
        // it only has to be close.
        var visibleCount = fields.filter(function (f) {
            var low = String(f.name).toLowerCase();
            return hidden.indexOf(low) === -1 && detailCols.indexOf(low) === -1;
        }).length;
        var floor = columnFloor(host.clientWidth - 2, visibleCount);

        var wrapText = String(this._opt(config, 'wrap') || 'no') === 'yes';
        if (wrapText) { host.classList.add('rk-grid-wrap'); }

        // Columns to size to their content, by title. Under fitColumns every
        // column gets an equal share of the panel, which gives a tier badge
        // the same width as a sentence of prose: the badge sits in a field of
        // nothing and the sentence is cut short. A column named here takes
        // exactly the width its widest value needs (widthGrow 0, no floor)
        // and the rest divide what remains. The floor is dropped on purpose:
        // it is there to stop a squeezed column vanishing, and a column sized
        // to its content cannot be squeezed.
        var fitContent = String(this._opt(config, 'fitContent') || '')
            .split(',').map(function (x) { return x.trim().toLowerCase(); })
            .filter(Boolean);
        var columns = fields.map(function (f, i) {
            var title = f.name;
            var numeric = looksNumeric(rows, i);
            var dateish = !numeric && looksDateLike(rows, i);
            var choices = (numeric || dateish) ? null : distinctValues(rows, i, 12);
            if (choices && (titleIsIdentity(title) || looksIdentifier(rows, i, choices))) {
                choices = null;
            }

            var col = {
                title: title,
                field: 'c' + i,
                headerFilter: choices ? 'list' : 'input',
                headerFilterPlaceholder: dateish
                    ? 'date, >, <, a..b'
                    : 'filter…',
                resizable: true,
                headerTooltip: title,
                // The full value on hover. Cells are ellipsised, and a Windows
                // path or a long CVE summary is exactly the content a reader
                // needs whole. Without this the only way to read one was to
                // widen the column, which under fitColumns has to take the room
                // from a neighbour, so a wide table had no answer at all.
                tooltip: function (e, cell) {
                    var v = cell.getValue();
                    if (v === null || v === undefined || v === '') { return false; }
                    v = String(v);
                    // Only when it is actually cut off, or every cell in the
                    // table sprouts a tooltip nobody asked for.
                    var el = cell.getElement();
                    return (el && el.scrollWidth > el.clientWidth + 1) ? v : false;
                },
                sorter: numeric ? 'number' : 'string',
                minWidth: floor,
                headerMenu: [{
                    label: 'Hide this column',
                    action: function (e, column) { column.hide(); },
                }],
            };
            if (dateish) {
                col.headerFilterFunc = dateFilter;
                col.headerTooltip = title +
                    ': 2026-08-28, since 2026-08-01, before 2026-08-01, ' +
                    '2026-08-01..2026-08-28, 2026-08-01..';
            }
            if (choices) {
                col.headerFilterParams = { values: choices, clearable: true };
                col.headerFilterFunc = '=';
            }
            if (numeric) { col.hozAlign = 'right'; }
            var lowTitle = String(title || '').toLowerCase();
            if (hidden.indexOf(lowTitle) !== -1 || detailCols.indexOf(lowTitle) !== -1) {
                col.visible = false;
            }
            if (fitContent.indexOf(lowTitle) !== -1) {
                var cw = contentWidth(rows, i, title);
                if (cveActionLinks && lowTitle === 'actions') { cw = Math.max(cw, 200); }
                if (lowTitle === 'cve') { cw = Math.max(cw, 152); }
                if (lowTitle === 'host') { cw = Math.min(360, cw + 58); }
                col.width = cw;
                col.widthGrow = 0;
                col.widthShrink = 0;
                col.minWidth = 0;
            } else if (fitContent.length) {
                col.widthGrow = 1;
                if (lowTitle === 'cve') { col.minWidth = Math.max(floor, 152); }
            } else if (lowTitle === 'cve') {
                col.minWidth = Math.max(floor, 152);
            }
            // Prose needs to wrap. Every other table in this app holds short
            // values where truncating with an ellipsis is the right call, but
            // a CVE description truncated at the column edge is useless, and
            // the encyclopaedia is mostly prose. Tabulator's textarea
            // formatter wraps and grows the row; it is opt in per panel so no
            // existing table changes shape.
            if (wrapText) {
                col.formatter = 'textarea';
                col.variableHeight = true;
            }

            if (cveActionLinks && lowTitle === 'actions') {
                col.headerFilter = false;
                col.headerSort = false;
                col.formatter = function (cell) {
                    var v = cell.getValue();
                    var text = v === null || v === undefined ? '' : String(v).trim();
                    if (!isVerifiedAdvisory(text)) {
                        var muted = document.createElement('span');
                        muted.className = 'rk-grid-muted';
                        muted.textContent = 'unavailable';
                        return muted;
                    }
                    var box = document.createElement('span');
                    box.className = 'rk-grid-actions';

                    var fLink = document.createElement('a');
                    fLink.className = 'rk-grid-action-link rk-grid-action-primary';
                    fLink.textContent = 'View findings';
                    fLink.target = '_blank';
                    fLink.rel = 'noopener';
                    fLink.href = cveFindingsHref(text);
                    fLink.setAttribute('aria-label', 'View open findings for ' + text);
                    fLink.addEventListener('click', function (ev) { ev.stopPropagation(); });

                    var aLink = document.createElement('a');
                    aLink.className = 'rk-grid-action-link';
                    aLink.textContent = 'Read advisory';
                    aLink.target = '_blank';
                    aLink.rel = 'noopener';
                    aLink.href = cveHref(text);
                    aLink.setAttribute('aria-label', 'Read advisory for ' + text);
                    aLink.addEventListener('click', function (ev) { ev.stopPropagation(); });

                    box.appendChild(fLink);
                    box.appendChild(aLink);
                    return box;
                };
            } else if (lowTitle === 'host') {
                // Keep the raw hostname visible and add a direct keyboard-accessible
                // Host detail link beside it, stopping click propagation so row
                // selection and row drilldown continue to work independently.
                col.formatter = function (cell) {
                    var v = cell.getValue();
                    var text = v === null || v === undefined ? '' : String(v).trim();
                    if (!isSingleHostname(text)) { return text; }
                    var wrap = document.createElement('span');
                    wrap.className = 'rk-grid-host-cell';
                    var nameSpan = document.createElement('span');
                    nameSpan.className = 'rk-grid-host-name';
                    nameSpan.textContent = text;
                    var link = document.createElement('a');
                    link.className = 'rk-grid-host-link';
                    link.textContent = 'detail \u2197';
                    link.target = '_blank';
                    link.rel = 'noopener';
                    link.title = 'Open Host detail for ' + text;
                    link.setAttribute('aria-label', 'Open Host detail for ' + text);
                    link.href = hostDetailHref(text);
                    link.addEventListener('click', function (ev) { ev.stopPropagation(); });
                    wrap.appendChild(nameSpan);
                    wrap.appendChild(link);
                    return wrap;
                };
            } else if (!isColoured(title)) {
                col.formatter = function (cell) {
                    var v = cell.getValue();
                    if (Array.isArray(v)) {
                        var list = document.createElement('div');
                        v.forEach(function (item) {
                            var line = document.createElement('div');
                            line.textContent = item === null || item === undefined ? '' : String(item);
                            list.appendChild(line);
                        });
                        return list;
                    }
                    var text = v === null || v === undefined ? '' : String(v);
                    if (!isVerifiedAdvisory(text)) { return text; }
                    var a = document.createElement('a');
                    a.className = 'rk-grid-cve';
                    a.textContent = text;
                    a.target = '_blank';
                    a.rel = 'noopener';
                    a.title = 'Open ' + text + ' in the advisory encyclopaedia';
                    a.href = cveHref(text);
                    a.addEventListener('click', function (ev) { ev.stopPropagation(); });
                    return a;
                };
            }
            if (isColoured(title)) {
                var isConfCol = lowTitle.indexOf('confidence') !== -1;
                col.formatter = function (cell) {
                    var v = cell.getValue();
                    var key = String(v === null || v === undefined ? '' : v).toLowerCase();
                    var colour = isConfCol ? CONFIDENCE_COLOR[key] : VALUE_COLOR[key];
                    var span = document.createElement('span');
                    span.textContent = v === null || v === undefined ? '' : v;
                    if (colour) {
                        span.className = isConfCol ? 'rk-grid-tag rk-grid-tag-evidence' : 'rk-grid-tag';
                        span.style.setProperty('--rk-marker', colour);
                    }
                    return span;
                };
            }
            return col;
        });

        var tableData = rows.map(function (r) {
            var o = {};
            for (var i = 0; i < r.length; i++) { o['c' + i] = r[i]; }
            return o;
        });

        function renderRowDetails(row) {
            var el = row.getElement();
            if (!el) { return; }
            var existing = el.querySelector('.rk-grid-details');
            var d = row.getData();
            if (!d._rkExpanded) {
                if (existing && existing.parentNode) { existing.parentNode.removeChild(existing); }
                return;
            }
            if (!existing) {
                existing = document.createElement('div');
                existing.className = 'rk-grid-details';
                var dl = document.createElement('dl');
                detailFieldDefs.forEach(function (df) {
                    var val = d[df.key];
                    var dt = document.createElement('dt');
                    dt.textContent = df.title;
                    var dd = document.createElement('dd');
                    dd.textContent = (val === null || val === undefined || val === '') ? 'unavailable' : String(val);
                    dl.appendChild(dt);
                    dl.appendChild(dd);
                });
                existing.appendChild(dl);
                el.appendChild(existing);
            }
        }

        if (detailFieldDefs.length) {
            columns.unshift({
                title: '',
                field: '_rkExpand',
                hozAlign: 'center',
                headerSort: false,
                headerFilter: false,
                resizable: false,
                download: false,
                width: 36,
                formatter: function (cell) {
                    var row = cell.getRow();
                    var open = !!row.getData()._rkExpanded;
                    var btn = document.createElement('button');
                    btn.type = 'button';
                    btn.className = 'rk-grid-expand';
                    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
                    btn.setAttribute('aria-label', open ? 'Hide row details' : 'Show row details');
                    btn.textContent = open ? '\u25be' : '\u25b8';
                    btn.addEventListener('click', function (ev) {
                        ev.stopPropagation();
                        var d = row.getData();
                        d._rkExpanded = !d._rkExpanded;
                        btn.setAttribute('aria-expanded', d._rkExpanded ? 'true' : 'false');
                        btn.setAttribute('aria-label', d._rkExpanded ? 'Hide row details' : 'Show row details');
                        btn.textContent = d._rkExpanded ? '\u25be' : '\u25b8';
                        renderRowDetails(row);
                        try { row.normalizeHeight(); } catch (e) { /* virtual mode */ }
                    });
                    return btn;
                },
            });
        }

        var selectable = String(this._opt(config, 'selectable') || 'no') === 'yes';
        var rowSelectableCheck = function (row) {
            if (!requireVerifiedId || cveFieldIdx < 0) { return true; }
            var d = row.getData();
            return isVerifiedAdvisory(d['c' + cveFieldIdx]);
        };
        if (selectable) {
            columns.unshift({
                formatter: 'rowSelection', titleFormatter: 'rowSelection',
                hozAlign: 'center', headerSort: false, width: 42, download: false,
                cellClick: function (e, cell) {
                    if (rowSelectableCheck(cell.getRow())) {
                        cell.getRow().toggleSelect();
                    }
                },
            });
        }

        var drillable = String(this._opt(config, 'drilldown') || 'enabled') !== 'disabled';

        try {
            this.table = new Tabulator(host, {
                data: tableData,
                columns: columns,
                selectableRows: selectable ? true : false,
                selectableRowsCheck: selectable ? rowSelectableCheck : undefined,
                rowFormatter: function (row) {
                    var el = row.getElement();
                    if (!el) { return; }
                    if (selectable && !rowSelectableCheck(row)) {
                        el.classList.add('rk-grid-unselectable');
                        el.title = 'Identifier unavailable: excluded from CVE-specific actions';
                    }
                    if (drillable) {
                        el.setAttribute('tabindex', '0');
                        el.setAttribute('role', 'row');
                    }
                    if (detailFieldDefs.length) {
                        renderRowDetails(row);
                    }
                },
                layout: 'fitColumns',
                resizableColumnGuide: true,
                renderVertical: 'virtual',
                height: '100%',
                placeholder: 'No rows match the filters above.',
                pagination: false,
                movableColumns: true,
            });
        } catch (e) {
            this._message('bad', 'The table could not be drawn', String(e && e.message || e));
            return;
        }

        // Fit the panel when first drawn, then get out of the way.
        //
        // fitColumns is right for an untouched table: every column visible, no
        // horizontal scrollbar under a two-column grid. It is wrong the moment
        // somebody drags a handle, because it caps the total at the panel width,
        // so a column can only grow by taking room from its neighbour and the
        // last column cannot grow at all. That is the resize that looked like it
        // snapped back: it had nowhere to go.
        //
        // So the constraint is released on the first drag rather than at draw
        // time. Every column is pinned at the width fitColumns gave it, the
        // layout stops fitting, and from then on widths are the operator's and
        // the table scrolls sideways if the sum exceeds the panel. Caught on the
        // way down, before the drag begins, so the first drag already behaves
        // like every one after it.
        var table = this.table;
        var freed = false;
        host.addEventListener('mousedown', function (ev) {
            if (freed || !ev.target || !ev.target.closest) { return; }
            if (!ev.target.closest('.tabulator-col-resize-handle')) { return; }
            freed = true;
            try {
                var widths = table.getColumns().map(function (c) { return c.getWidth(); });
                // Both, and the second one is the one that matters. Tabulator's
                // Layout module reads options.layout once, in initialize, and
                // keeps it in this.mode:
                //
                //   initialize() { var e = this.table.options.layout;
                //                  modes[e] ? this.mode = e : ... }
                //
                // so setting the option afterwards changes nothing at all. The
                // option is set as well only to keep the two from disagreeing if
                // anything later reads it.
                table.options.layout = 'fitData';
                if (table.modules && table.modules.layout) {
                    table.modules.layout.mode = 'fitData';
                }
                table.getColumns().forEach(function (c, i) {
                    if (widths[i]) { c.setWidth(widths[i]); }
                });
            } catch (err) {
                // A layout that cannot be released is not worth losing the table
                // over; the resize simply keeps its old behaviour.
                freed = false;
            }
        }, true);

        // The visible row count is the one number that tells a reader whether
        // a filter did anything, and with a virtual renderer they cannot count
        // the rows themselves -- only ~40 exist in the DOM at any time.
        //
        // Driven off dataFiltered's own rows argument rather than
        // getDataCount(): the count is queried before Tabulator has finished
        // applying the filter, so it reports the pre-filter total and the
        // label sits there looking authoritative and wrong.
        function setCount(shown) {
            var hasTotal = isFinite(totalCountNum) && totalCountNum > rows.length;
            if (hasTotal) {
                var rangeBit = pageRangeStr ? (' (rows ' + pageRangeStr + ' of ' + totalCountNum.toLocaleString() + ' matched)') : (' of ' + totalCountNum.toLocaleString() + ' matched');
                count.textContent = shown === rows.length
                    ? rows.length.toLocaleString() + ' loaded' + rangeBit
                    : shown.toLocaleString() + ' shown of ' + rows.length.toLocaleString() + ' loaded' + rangeBit;
                return;
            }
            count.textContent = shown === rows.length
                ? shown.toLocaleString() + ' rows'
                : shown.toLocaleString() + ' of ' + rows.length.toLocaleString() + ' rows shown';
        }
        setCount(rows.length);

        // Redraw once the table has actually been built.
        //
        // fitColumns measures the row holder, and at construction time the
        // virtual renderer has not yet said how tall the rows will be -- so on
        // a table long enough to need a vertical scrollbar Tabulator hands out
        // the full width, the scrollbar then takes about fifteen pixels of it,
        // and the difference becomes a horizontal scrollbar under a table that
        // fits. This redraw measures the width that exists a frame later, and
        // is the first point at which the column floor can be fitted to it.
        // Only the first, though: the box keeps moving after this.
        this.table.on('tableBuilt', function () {
            var gen = self._generation;
            requestAnimationFrame(function () { self._settle(gen, true); });
            // One pass on the next frame is not enough, and believing it was is
            // what left a hairline scrollbar on a panel that plainly fits. See
            // _watchSettling.
            self._watchSettling(host, gen);
        });
        this.table.on('dataFiltered', function (filters, filteredRows) {
            setCount(filteredRows ? filteredRows.length : rows.length);
            // Filtering can take the vertical scrollbar away, or bring it back,
            // and that changes the width fitColumns had to divide by fifteen
            // pixels. Tabulator does not re-run the layout for a filter, so the
            // columns keep the width they were given and leave a strip of empty
            // panel beside them -- or, the other way round, spill over the edge.
            // Only redraw when the scrollbar actually changed state: a full
            // redraw on every keystroke of a header filter is not free with ten
            // thousand rows behind it.
            requestAnimationFrame(function () { self._resyncWidth(); });
        });

        // Selection is published as a DOM event rather than handled here.
        //
        // The page that owns the action owns the button: this component is on
        // five dashboards and only one of them can accept a risk. Emitting an
        // event lets that page listen without every other panel growing a
        // control it must not have. Column names travel with it so the
        // listener is not guessing at positions.
        if (selectable) {
            var emit = function () {
                var picked = self.table.getSelectedData().filter(function (d) {
                    if (!requireVerifiedId || cveFieldIdx < 0) { return true; }
                    return isVerifiedAdvisory(d['c' + cveFieldIdx]);
                }).map(function (d) {
                    var o = {};
                    for (var i = 0; i < fields.length; i++) { o[fields[i].name] = d['c' + i]; }
                    return o;
                });
                // Column names travel with EVERY event, including the empty
                // one. A page with two selectable grids has to know which of
                // them just cleared, and an empty row list says nothing about
                // where it came from -- so deselecting left the other grid's
                // buttons armed and its summary on screen.
                self.el.dispatchEvent(new CustomEvent('riskability-grid-selection', {
                    bubbles: true,
                    detail: {
                        rows: picked,
                        columns: fields.map(function (f) { return f.name; }),
                    },
                }));
            };
            this.table.on('rowSelectionChanged', emit);
        }

        // Drilldown, so <drilldown> blocks in Simple XML keep working.
        //
        // This is the main thing a custom table gives up against the native
        // one, and two panels depend on it: Overview links a host into the
        // Hosts dashboard, and the MITRE summary opens attack.mitre.org. Token
        // names mirror Splunk's own table -- row.<Column> for every column of
        // the clicked row, plus click.name / click.value for the cell -- so the
        // existing $row.hostname$ and $row.Technique$ references resolve
        // unchanged.
        if (drillable) {
            var emitRowDrilldown = function (rowData, clickCol, clickVal, domEvent) {
                var payload = {};
                for (var i = 0; i < fields.length; i++) {
                    var v = rowData['c' + i];
                    payload[fields[i].name] = v;
                    payload['row.' + fields[i].name] = v;
                }
                payload['click.name'] = clickCol || (fields[0] ? fields[0].name : '');
                payload['click.value'] = clickVal !== undefined ? clickVal : rowData.c0;
                payload['name'] = payload['click.name'];
                payload['value'] = payload['click.value'];
                self.drilldown({
                    action: SplunkVisualizationBase.FIELD_VALUE_DRILLDOWN,
                    data: payload,
                }, domEvent);
            };
            this.table.on('cellClick', function (e, cell) {
                emitRowDrilldown(
                    cell.getRow().getData(),
                    cell.getColumn().getDefinition().title,
                    cell.getValue(),
                    e
                );
            });
            // Keyboard support for clickable rows: Enter/Space on a focused
            // row emits the exact same drilldown payload as a pointer click.
            host.addEventListener('keydown', function (ev) {
                if (ev.key !== 'Enter' && ev.key !== ' ') { return; }
                var t = ev.target;
                if (!t || !t.classList || !t.classList.contains('tabulator-row')) { return; }
                var allRows = self.table ? self.table.getRows('visible') : [];
                for (var r = 0; r < allRows.length; r++) {
                    if (allRows[r].getElement() === t) {
                        ev.preventDefault();
                        emitRowDrilldown(allRows[r].getData(), fields[0] ? fields[0].name : '', allRows[r].getData().c0, ev);
                        break;
                    }
                }
            });
            host.classList.add('rk-grid-clickable');
        }
    },

    /* Keep watching after the table is built, because the box it was built for
     * is not the box it ends up in.
     *
     * The layout this table gets at tableBuilt is provisional in three ways at
     * once: a Splunk panel is still settling its width while sibling panels
     * finish their own searches, web fonts have not necessarily loaded so every
     * header and cell is being measured in a fallback face, and the vertical
     * scrollbar may not exist yet -- and its arrival takes about fifteen pixels
     * out of the width the columns were just fitted to. One pass on the next
     * animation frame measures all three before they are true, finds an
     * overflow of zero, and correctly does nothing to a layout that goes on to
     * overflow by a pixel a moment later.
     *
     * Nothing then re-ran the layout, because Tabulator's ResizeTable module is
     * deliberately not registered -- it redraws without re-fitting the column
     * floor or shaving the remainder, which is half the job -- so the only
     * relayout was Splunk's reflow() on a WINDOW resize. A container that moved
     * on its own was never noticed. That is exactly the reported symptom: a
     * hairline scrollbar that no measurement could find and that any resize,
     * including opening devtools to go looking for it, cleared for good.
     *
     * So every settling event gets a pass, and each is idempotent. */
    _watchSettling: function (host, gen) {
        var self = this;

        // The host, and the rows.
        //
        // The host is the panel's width arriving. Not the table holder: the
        // holder's own width changes when the vertical scrollbar comes and
        // goes, which a settle can cause, so observing it would let this
        // retrigger itself. The host is sized by the panel and by nothing this
        // code does.
        //
        // The rows are watched for their HEIGHT, which sounds like the wrong
        // axis and is the important one. When the rows grow past the holder a
        // vertical scrollbar appears and takes about fifteen pixels out of the
        // width the columns were fitted to -- and not one element on the page
        // changed width, so nothing else can notice. That is a table laid out
        // for a box it no longer has, with no resize of any kind to correct it,
        // which is the shape of a scrollbar that only a manual resize clears.
        //
        // A settle does change the rows' width, so this observer fires itself
        // once more. It converges: the second pass finds the holder the same
        // width, does no relayout, and its shave is already satisfied.
        if (typeof ResizeObserver === 'function') {
            this._observer = new ResizeObserver(function () {
                self._scheduleSettle(gen, 120);
            });
            var rows = this.el.querySelector('.tabulator-tableholder .tabulator-table');
            try {
                this._observer.observe(host);
                if (rows) { this._observer.observe(rows); }
            } catch (e) { /* torn down */ }
        }

        // Fonts change text metrics, text metrics change what fits, and Windows
        // ships different metrics from this build machine -- which is why a
        // remainder that is zero here is a pixel there.
        if (document.fonts && document.fonts.ready && document.fonts.ready.then) {
            document.fonts.ready.then(function () {
                self._settle(gen, true);
            }, function () { /* no fonts API answer; the backstops still run */ });
        }

        // Backstop, for the case neither of the above reports: the panel simply
        // finishes laying out a few frames after the table was built, at the
        // same width, and the only thing that changed is that the numbers are
        // now true.
        this._backstop(gen, 300);
        this._backstop(gen, 1500);
    },

    _backstop: function (gen, delay) {
        var self = this;
        var t = setTimeout(function () {
            var i = self._timers.indexOf(t);
            if (i !== -1) { self._timers.splice(i, 1); }
            self._settle(gen, true);
        }, delay);
        this._timers.push(t);
    },

    /* Coalesced, because a container resize arrives as a burst and a redraw of
     * ten thousand rows per frame of a drag is not free. */
    _scheduleSettle: function (gen, delay) {
        var self = this;
        if (this._debounce) { clearTimeout(this._debounce); }
        this._debounce = setTimeout(function () {
            self._debounce = null;
            self._settle(gen, false);
        }, delay);
    },

    /* One settling pass, and the only order of operations in this file: fit the
     * floor to the width that exists, lay out against it, then take off the
     * remainder. Callers do not do these separately.
     *
     * force is for events that change what the columns measure rather than how
     * much room they have -- fonts arriving, a Splunk reflow -- where the
     * holder is the same width but the layout inside it is not. Without it a
     * pass at an unchanged width skips straight to the shave, which is what
     * makes the repeated backstops cheap. */
    _settle: function (gen, force) {
        if (!this.table || gen !== this._generation) { return; }
        var holder = this.el.querySelector('.tabulator-tableholder');
        // A panel laid out while hidden measures zero, and a layout against
        // zero is worse than no layout at all.
        if (!holder || !holder.clientWidth) { return; }
        try {
            if (force || holder.clientWidth !== this._laidOutAt) {
                this._laidOutAt = holder.clientWidth;
                this._fitColumnFloor();
                this.table.redraw(true);
                // The redraw itself can bring the vertical scrollbar in or take
                // it away, and that is fifteen pixels off the width the columns
                // were just fitted to. Once more, at most, is enough: the
                // scrollbar cannot change again without the row count changing.
                if (holder.clientWidth !== this._laidOutAt) {
                    this._laidOutAt = holder.clientWidth;
                    this._fitColumnFloor();
                    this.table.redraw(true);
                }
                this._scrolledVertically = holder.scrollHeight > holder.clientHeight;
            }
            this._shaveHairlineOverflow();

            // Check the work, once. After a settle there is exactly one honest
            // reason for a horizontal scrollbar: the columns are down at their
            // floor and the table really is wider than the panel, which is the
            // Findings grid and is correct. Anything else is a layout fitted to
            // a box that has since moved -- most often a vertical scrollbar
            // that arrived with the rows, taking a scrollbar's width out of the
            // room the columns were just given. The shave declines that one on
            // purpose, because a whole scrollbar's width is too much to take
            // out of one column, and a relayout is the right answer anyway.
            if (this._overflowingAboveFloor(holder)) {
                this._fitColumnFloor();
                this.table.redraw(true);
                this._scrolledVertically = holder.scrollHeight > holder.clientHeight;
                this._shaveHairlineOverflow();
            }
        } catch (e) { /* torn down mid-pass */ }
    },

    /* Does this table overflow while its columns still have room to give?
     *
     * fitColumns pushes every flexible column down to its floor before it lets
     * a table overflow, so a table that overflows with columns ABOVE the floor
     * was not laid out against the width it currently has. Cheap enough to ask
     * after every settle and the only way to tell a stale layout from a table
     * that is honestly too wide. */
    _overflowingAboveFloor: function (holder) {
        if (holder.scrollWidth <= holder.clientWidth) { return false; }
        var slack = false;
        this.table.getColumns().forEach(function (c) {
            if (!c.isVisible() || (c.getDefinition() || {}).width) { return; }
            var col = c._getSelf ? c._getSelf() : null;
            if (col && col.minWidth && c.getWidth() > col.minWidth) { slack = true; }
        });
        return slack;
    },

    /* Take a rounding remainder off the widest column, so no scrollbar is drawn
     * for it. See HAIRLINE_OVERFLOW.
     *
     * Measured against Tabulator's own column widths, NOT against
     * scrollWidth - clientWidth, because those two are integers and this
     * overflow is not. fitColumns divides the holder's fractional
     * getBoundingClientRect() width among the columns, and subtracts the
     * vertical scrollbar as offsetWidth - clientWidth -- the difference of two
     * ROUNDED numbers. At 125% Windows scaling a scrollbar is not a whole
     * number of CSS pixels, so that estimate can come out a fraction short, the
     * columns sum to a fraction more than the box they sit in, and Chrome
     * answers a third of a pixel with a full-height scrollbar. The DOM then
     * rounds the same fraction back to zero, so every probe of "how much does
     * this overflow" honestly answers "nothing" while the bar sits there in
     * front of the reader. That is why this was measured clean four times.
     * Tabulator's numbers are exact; they are what is used.
     *
     * The target is a whole pixel INSIDE clientWidth, which is itself rounded
     * and can therefore claim up to half a pixel of room that does not exist.
     * So a table that already fits gives up one pixel at its right edge, which
     * nobody can see, rather than landing exactly on a boundary that is only
     * approximately where the DOM says it is.
     *
     * Deliberately does not redraw: fitColumns would recompute the very widths
     * this is correcting. Every caller runs it as the last step after its own
     * redraw, so the correction survives until the next layout, which corrects
     * itself again. */
    _shaveHairlineOverflow: function () {
        if (!this.table) { return; }
        var holder = this.el.querySelector('.tabulator-tableholder');
        if (!holder || !holder.clientWidth) { return; }

        var total = 0, flex = [];
        this.table.getColumns().forEach(function (c) {
            if (!c.isVisible()) { return; }
            total += c.getWidth() || 0;
            // A column with a declared width (the selection checkbox) is not
            // the layout's to give away.
            if (!(c.getDefinition() || {}).width) { flex.push(c); }
        });
        if (!flex.length) { return; }

        var over = total - (holder.clientWidth - 1);
        // The DOM gets the last word when it reports MORE overflow than the
        // column widths account for: something the sum cannot see, a cell that
        // refuses to be narrowed, is a real overflow.
        var domOver = holder.scrollWidth - holder.clientWidth;
        if (domOver > 0 && domOver + 1 > over) { over = domOver + 1; }
        if (over <= 0 || over > HAIRLINE_OVERFLOW) { return; }

        // The widest column that can actually pay. A column already at the
        // floor has nothing to give, and forcing it below would start the fight
        // fitColumns is meant to settle -- setWidth would silently clamp back
        // to the floor and leave the scrollbar exactly where it was.
        var widest = null, i, col, min;
        for (i = 0; i < flex.length; i++) {
            col = flex[i]._getSelf ? flex[i]._getSelf() : null;
            min = col && col.minWidth ? col.minWidth : MIN_COL_WIDTH;
            if (flex[i].getWidth() - over < min) { continue; }
            if (!widest || flex[i].getWidth() > widest.getWidth()) { widest = flex[i]; }
        }
        if (!widest) { return; }
        try { widest.setWidth(widest.getWidth() - over); } catch (e) { /* torn down */ }
    },

    /* Redraw only if the vertical scrollbar has appeared or disappeared since
     * the last layout, because that is the only thing that silently changes the
     * width the columns were fitted to. */
    _resyncWidth: function () {
        if (!this.table) { return; }
        var holder = this.el.querySelector('.tabulator-tableholder');
        if (!holder) { return; }
        var scrolls = holder.scrollHeight > holder.clientHeight;
        if (scrolls === this._scrolledVertically) { return; }
        this._settle(this._generation, true);
    },

    /* Re-fit the per-column floor to the width the table actually has.
     *
     * minWidth is a column property, not a layout-time calculation, so it has
     * to be recomputed whenever the panel changes width -- a browser resize, a
     * zoom change, Splunk reflowing the dashboard. Left at the width it was
     * built for, a table that fitted at 1440px overflows by a few pixels at
     * 960px and grows the same pointless scrollbar. */
    _fitColumnFloor: function () {
        if (!this.table) { return; }
        var holder = this.el.querySelector('.tabulator-tableholder');
        if (!holder || !holder.clientWidth) { return; }

        var flex = [], fixed = 0;
        this.table.getColumns().forEach(function (c) {
            if (!c.isVisible()) { return; }
            var def = c.getDefinition() || {};
            // A column with a declared width (the selection checkbox) does not
            // take a share of what is left; it takes its width off the top.
            if (def.width) { fixed += parseInt(def.width, 10) || 0; }
            else { flex.push(c); }
        });
        if (!flex.length) { return; }

        var want = columnFloor(holder.clientWidth - fixed, flex.length);
        flex.forEach(function (c) {
            var col = c._getSelf ? c._getSelf() : null;
            if (col && col.minWidth !== want) { col.setMinWidth(want); }
        });
    },

    reflow: function () {
        // A panel initialised while hidden measures 0x0, and Tabulator's
        // virtual renderer then believes no rows are visible.
        this._settle(this._generation, true);
    },

    remove: function () {
        this._clear();
    },
});
