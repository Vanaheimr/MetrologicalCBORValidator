import { bytesToHex } from '@vanaheimr/metrological-cbor';
import { containsByte, rangeLabel } from './offsets.mjs';

const $ = (id) => document.getElementById(id);
const PAGE = 256;

// Keep each range on its rendered row, including map keys. Only rows in
// the bounded tree can be selected. Bytes beyond it select their parent.
export function markRange(row, range) {
    row.byteRange = range;
    row.dataset.start = range.start;
    row.dataset.end = range.end;
    const label = document.createElement('span');
    label.className = 'offset';
    label.textContent = '@' + rangeLabel(range);
    const colon = row.querySelector(':scope > .colon');
    if (colon) colon.after(label);
    else row.prepend(label);
    if (!row.matches('.key')) row.tabIndex = -1;
}

export function inspectBytes(bytes, comparison) {
    const tree = $('tree');
    const dump = $('hexOut');
    const rows = [...tree.querySelectorAll('[data-start]')];
    const nodes = rows.filter((row) => !row.matches('.key'));
    // Keep the byte index, but leave large, initially collapsed lists out
    // of the live DOM until opened. A byte selection can cross that boundary.
    const owners = new WeakMap();
    const deferred = new WeakMap();
    function expand(details) {
        const content = deferred.get(details);
        if (content) {
            details.append(content);
            deferred.delete(details);
        }
        details.open = true;
    }
    for (const details of tree.querySelectorAll('details:not([open])')) {
        const content = details.lastElementChild;
        owners.set(content, details);
        deferred.set(details, content);
        content.remove();
        details.ontoggle = () => {
            if (details.open) expand(details);
        };
    }
    const { deterministic, identical, firstDifference } = comparison;
    let activeRow,
        tabRow = nodes[0],
        offset = 0,
        pageStart = -1;
    tabRow.tabIndex = 0;
    $('hexMeta').textContent = bytes.length + ' bytes';
    $('differences').hidden = identical;
    $('compareStatus').textContent = identical
        ? 'Identical to the original bytes.'
        : `First difference at byte ${firstDifference}. Original ${bytes.length} bytes · deterministic ${deterministic.length} bytes.`;
    $('canonicalHex').textContent = identical
        ? ''
        : bytesToHex(deterministic)
              .replace(/(.{8})/g, '$1 ')
              .trimEnd();

    function drawPage(start) {
        if (start === pageStart) return;
        pageStart = start;
        const end = Math.min(start + PAGE, bytes.length);
        const fragment = document.createDocumentFragment();
        for (let i = start; i < end; i++) {
            const button = document.createElement('button');
            button.type = 'button';
            button.tabIndex = -1;
            button.dataset.byte = i;
            button.textContent = bytes[i].toString(16).padStart(2, '0').toUpperCase();
            button.setAttribute('aria-label', `Byte ${i}, ${button.textContent}`);
            if (bytes[i] !== deterministic[i]) button.className = 'different';
            fragment.append(button);
        }
        dump.replaceChildren(fragment);
        $('bytePage').textContent = `Bytes ${start}–${end - 1}`;
        $('prevBytes').disabled = start === 0;
        $('nextBytes').disabled = end === bytes.length;
        $('prevBytes').hidden = $('nextBytes').hidden = bytes.length <= PAGE;
    }

    function select(row, index) {
        activeRow?.classList.remove('selected');
        activeRow = row;
        activeRow.classList.add('selected');
        tabRow.tabIndex = -1;
        tabRow = row.closest('summary, .leaf');
        tabRow.tabIndex = 0;
        offset = index;
        drawPage(index - (index % PAGE));
        const range = row.byteRange;
        for (const cell of dump.children) {
            const pos = Number(cell.dataset.byte);
            cell.classList.toggle('selected', containsByte(range, pos));
            cell.tabIndex = pos === index ? 0 : -1;
        }
        $('selection').textContent = `Byte ${index} · selected range ${rangeLabel(range)}`;
    }

    function selectByte(index, focus = false) {
        index = Math.min(bytes.length - 1, Math.max(0, index));
        // Descendants follow their container in DOM order.
        const row = rows.findLast((candidate) => containsByte(candidate.byteRange, index));
        for (let parent = row.parentElement; parent !== tree; parent = parent.parentElement ?? owners.get(parent))
            if (parent.tagName === 'DETAILS') expand(parent);
        select(row, index);
        const rect = row.getBoundingClientRect();
        const view = tree.getBoundingClientRect();
        if (rect.top < view.top || rect.bottom > view.bottom) tree.scrollTop += rect.top - view.top - view.height / 2;
        if (focus) dump.children[index - pageStart].focus();
    }
    $('prevBytes').onclick = () => selectByte(pageStart - PAGE, true);
    $('nextBytes').onclick = () => selectByte(pageStart + PAGE, true);
    $('firstDiff').onclick = () => selectByte(firstDifference, true);
    dump.onclick = (event) => {
        const cell = event.target.closest('[data-byte]');
        if (cell) selectByte(Number(cell.dataset.byte));
    };
    dump.onkeydown = (event) => {
        const columns = Math.round(dump.clientWidth / dump.firstElementChild.offsetWidth);
        const target = {
            ArrowLeft: offset - 1,
            ArrowRight: offset + 1,
            ArrowDown: offset + columns,
            ArrowUp: offset - columns,
            Home: 0,
            End: bytes.length - 1,
            PageDown: offset + PAGE,
            PageUp: offset - PAGE,
        }[event.key];
        if (target !== undefined) {
            event.preventDefault();
            selectByte(target, true);
        }
    };
    function selectRow(event) {
        const row = event.target.closest('[data-start]');
        if (!row) return;
        if (row.matches('.key')) event.preventDefault();
        select(row, row.byteRange.start);
    }
    tree.onclick = selectRow;
    tree.onkeydown = (event) => {
        const row = event.target.closest('summary, .leaf');
        if (!row) return;
        const parent = row.parentElement;
        const container = row.tagName === 'SUMMARY';
        let target;
        if (event.key === 'ArrowLeft') {
            if (container && parent.open) parent.open = false;
            else target = parent.parentElement.closest('details')?.firstElementChild;
        } else if (event.key === 'ArrowRight' && container) {
            if (!parent.open) expand(parent);
            else target = parent.lastElementChild.querySelector('summary, .leaf');
        } else if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
            const visible = nodes.filter((node) => node.getClientRects().length);
            const current = visible.indexOf(row);
            target = {
                ArrowDown: visible[current + 1],
                ArrowUp: visible[current - 1],
                Home: visible[0],
                End: visible.at(-1),
            }[event.key];
        } else if (event.key === 'Enter' || event.key === ' ') {
            if (container) return;
            selectRow(event);
        } else return;
        event.preventDefault();
        if (target) {
            select(target, target.byteRange.start);
            target.focus();
        }
    };
    drawPage(0);
    $('selection').textContent = 'No byte selected.';
    dump.firstElementChild.tabIndex = 0;
}
