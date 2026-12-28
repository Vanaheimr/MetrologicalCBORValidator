import { bytesToHex } from '@vanaheimr/metrological-cbor';
import { containsByte, rangeLabel } from './offsets.ts';
import type { ByteRange } from './offsets.ts';
import type { Comparison, Diagnostic } from './model.ts';
import { msg, byteCount } from './i18n.ts';
import { setText, refreshLanguage } from './language.ts';
import { $ } from './dom.ts';

const ranges = new WeakMap<HTMLElement, ByteRange>();
function rangeFor(row: HTMLElement) {
    const range = ranges.get(row);
    if (!range) throw new Error('Missing byte range on tree row.');
    return range;
}

function closestRow(event: Event, selector: string) {
    return event.target instanceof Element ? event.target.closest<HTMLElement>(selector) : null;
}

const PAGE = 256;

// Keep each range on its rendered row, including map keys. Only rows in
// the bounded tree can be selected. Bytes beyond it select their parent.
export function markRange(row: Element | null, range: ByteRange | undefined) {
    if (!(row instanceof HTMLElement) || !range) throw new Error('Missing tree node or byte range.');
    ranges.set(row, range);
    row.dataset.start = String(range.start);
    row.dataset.end = String(range.end);
    const label = document.createElement('span');
    label.className = 'offset';
    label.textContent = '@' + rangeLabel(range);
    const colon = row.querySelector(':scope > .colon');
    if (colon) colon.after(label);
    else row.prepend(label);
    if (!row.matches('.key')) row.tabIndex = -1;
}

let selected: number | null = null;

/** The byte the user selected last, or null. */
export const selectedByte = () => selected;

export interface InspectOptions {
    // Offer to change the selected byte.
    editable?: boolean;
    // The byte that was changed.
    changed?: number | null;
}

export function inspectBytes(
    bytes: Uint8Array,
    comparison: Comparison | null,
    diagnostics: Diagnostic[],
    { editable = false, changed = null }: InspectOptions = {}
) {
    selected = null;
    $('tamperByte').hidden = true;
    const tree = $('tree');
    const dump = $('hexOut');
    const endMarker = $('byteEnd');
    const problems = new Map<number, Diagnostic>();
    for (const diagnostic of diagnostics) {
        const index = diagnostic.byteOffset;
        if (index !== null && problems.get(index)?.severity !== 'error') problems.set(index, diagnostic);
    }
    const eof = problems.get(bytes.length);
    setText(
        endMarker,
        eof
            ? msg(
                  `End of input at byte ${bytes.length} · ${eof.code}`,
                  `Eingabeende bei Byte ${bytes.length} · ${eof.code}`
              )
            : ''
    );
    setText(
        $('byteHint'),
        comparison
            ? msg(
                  'Offsets start at 0. Select a byte or a row in Structure. Arrow keys move the selection.',
                  'Die Zählung beginnt bei 0. Wählen Sie ein Byte oder eine Zeile in der Struktur. Mit den Pfeiltasten ändern Sie die Auswahl.'
              )
            : msg(
                  'Offsets start at 0. Arrow keys move the selection. Decoding stopped before the structure could be shown.',
                  'Die Zählung beginnt bei 0. Die Pfeiltasten ändern die Auswahl. Die Dekodierung wurde vor der Strukturanzeige abgebrochen.'
              )
    );
    const rows = [...tree.querySelectorAll<HTMLElement>('[data-start]')];
    const nodes = rows.filter((row) => !row.matches('.key'));
    // Keep the byte index, but leave large, initially collapsed lists out
    // of the live DOM until opened. A byte selection can cross that boundary.
    const owners = new WeakMap<Element, HTMLDetailsElement>();
    const deferred = new WeakMap<HTMLDetailsElement, Element>();
    function expand(details: HTMLDetailsElement) {
        const content = deferred.get(details);
        if (content) {
            refreshLanguage(content);
            details.append(content);
            deferred.delete(details);
        }
        details.open = true;
    }
    for (const details of tree.querySelectorAll<HTMLDetailsElement>('details:not([open])')) {
        const content = details.lastElementChild;
        if (!content) continue;
        owners.set(content, details);
        deferred.set(details, content);
        content.remove();
        details.ontoggle = () => {
            if (details.open) expand(details);
        };
    }
    const { deterministic, identical, firstDifference } = comparison ?? {
        deterministic: bytes,
        identical: true,
        firstDifference: null,
    };
    let activeRow: HTMLElement | undefined,
        tabRow: HTMLElement | undefined = nodes[0],
        offset = 0,
        pageStart = -1;
    if (tabRow) tabRow.tabIndex = 0;
    setText($('hexMeta'), byteCount(bytes.length));
    $('differences').hidden = identical;
    setText(
        $('compareStatus'),
        identical
            ? msg('Identical to the original bytes.', 'Identisch mit den ursprünglichen Bytes.')
            : msg(
                  `First difference at byte ${firstDifference}. Original ${bytes.length} bytes · deterministic ${deterministic.length} bytes.`,
                  `Erster Unterschied bei Byte ${firstDifference}. Original ${bytes.length} Byte · deterministisch ${deterministic.length} Byte.`
              )
    );
    $('canonicalHex').textContent = identical
        ? ''
        : bytesToHex(deterministic)
              .replace(/(.{8})/g, '$1 ')
              .trimEnd();

    function drawPage(start: number) {
        if (start === pageStart) return;
        pageStart = start;
        const end = Math.min(start + PAGE, bytes.length);
        const fragment = document.createDocumentFragment();
        for (let i = start; i < end; i++) {
            const button = document.createElement('button');
            button.type = 'button';
            button.tabIndex = -1;
            button.dataset.byte = String(i);
            button.textContent = bytes[i].toString(16).padStart(2, '0').toUpperCase();
            const problem = problems.get(i);
            const label = `Byte ${i}, ${button.textContent}`;
            setText(
                button,
                problem
                    ? msg(
                          `${label}, ${problem.severity}, ${problem.code}`,
                          `${label}, ${problem.severity === 'error' ? 'Fehler' : 'Warnung'}, ${problem.code}`
                      )
                    : label,
                'aria-label'
            );
            if (bytes[i] !== deterministic[i]) button.classList.add('different');
            if (i === changed) button.classList.add('byte-changed');
            if (problem) {
                button.classList.add('byte-' + problem.severity);
                button.title = problem.code;
            }
            fragment.append(button);
        }
        dump.replaceChildren(fragment);
        endMarker.hidden = !eof || end !== bytes.length;
        $('bytePage').textContent = `Bytes ${start}–${end - 1}`;
        $('prevBytes').disabled = start === 0;
        $('nextBytes').disabled = end === bytes.length;
        $('prevBytes').hidden = $('nextBytes').hidden = bytes.length <= PAGE;
    }

    function select(row: HTMLElement | undefined, index: number) {
        activeRow?.classList.remove('selected');
        activeRow = row;
        if (row) {
            row.classList.add('selected');
            if (tabRow) tabRow.tabIndex = -1;
            tabRow = row.closest<HTMLElement>('summary, .leaf') ?? row;
            tabRow.tabIndex = 0;
        }
        offset = selected = index;
        $('tamperByte').hidden = !editable;
        drawPage(index - (index % PAGE));
        const range = row ? rangeFor(row) : { start: index, end: index + 1 };
        for (const cell of dump.querySelectorAll('button')) {
            const pos = Number(cell.dataset.byte);
            cell.classList.toggle('selected', containsByte(range, pos));
            cell.tabIndex = pos === index ? 0 : -1;
        }
        const code = problems.get(index)?.code;
        const suffix = code ? ` · ${code}` : '';
        setText(
            $('selection'),
            msg(
                `Byte ${index}` + (row ? ` · selected range ${rangeLabel(range)}` : '') + suffix,
                `Byte ${index}` + (row ? ` · ausgewählter Bereich ${rangeLabel(range)}` : '') + suffix
            )
        );
    }

    function selectByte(index: number, focus = false) {
        index = Math.min(bytes.length - 1, Math.max(0, index));
        // Descendants follow their container in DOM order.
        const row = rows.findLast((candidate) => containsByte(rangeFor(candidate), index));
        for (
            let parent: Element | null = row?.parentElement ?? null;
            parent && parent !== tree;
            parent = parent.parentElement ?? owners.get(parent) ?? null
        )
            if (parent instanceof HTMLDetailsElement) expand(parent);
        select(row, index);
        if (row) {
            const rect = row.getBoundingClientRect();
            const view = tree.getBoundingClientRect();
            if (rect.top < view.top || rect.bottom > view.bottom)
                tree.scrollTop += rect.top - view.top - view.height / 2;
        }
        if (focus) dump.querySelectorAll('button')[index - pageStart]?.focus();
    }
    $('prevBytes').onclick = () => selectByte(pageStart - PAGE, true);
    $('nextBytes').onclick = () => selectByte(pageStart + PAGE, true);
    $('firstDiff').onclick = firstDifference === null ? null : () => selectByte(firstDifference, true);
    dump.onclick = (event) => {
        const cell = closestRow(event, '[data-byte]');
        if (cell) selectByte(Number(cell.dataset.byte));
    };
    dump.onkeydown = (event) => {
        const first = dump.querySelector('button');
        if (!first) return;
        const columns = Math.round(dump.clientWidth / first.offsetWidth);
        const targets: Record<string, number> = {
            ArrowLeft: offset - 1,
            ArrowRight: offset + 1,
            ArrowDown: offset + columns,
            ArrowUp: offset - columns,
            Home: 0,
            End: bytes.length - 1,
            PageDown: offset + PAGE,
            PageUp: offset - PAGE,
        };
        const target = targets[event.key];
        if (target !== undefined) {
            event.preventDefault();
            selectByte(target, true);
        }
    };
    function selectRow(event: Event) {
        const row = closestRow(event, '[data-start]');
        if (!row) return;
        if (row.matches('.key')) event.preventDefault();
        select(row, rangeFor(row).start);
    }
    tree.onclick = selectRow;
    tree.onkeydown = (event) => {
        const row = closestRow(event, 'summary, .leaf');
        if (!row) return;
        const parent = row.parentElement;
        if (!parent) return;
        const container = row.tagName === 'SUMMARY' && parent instanceof HTMLDetailsElement;
        let target: HTMLElement | null | undefined;
        if (event.key === 'ArrowLeft') {
            if (container && parent.open) parent.open = false;
            else target = parent.parentElement?.closest('details')?.querySelector<HTMLElement>(':scope > summary');
        } else if (event.key === 'ArrowRight' && container) {
            if (!parent.open) expand(parent);
            else target = parent.lastElementChild?.querySelector<HTMLElement>('summary, .leaf');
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
            select(target, rangeFor(target).start);
            target.focus();
        }
    };
    function jump(index: number) {
        if (index === bytes.length && eof) {
            showEnd();
            endMarker.focus();
        } else selectByte(index, true);
    }
    function showEnd() {
        const last = Math.max(0, bytes.length - 1);
        drawPage(last - (last % PAGE));
        offset = last;
        for (const cell of dump.querySelectorAll('button')) {
            cell.classList.remove('selected');
            cell.tabIndex = Number(cell.dataset.byte) === last ? 0 : -1;
        }
        setText(
            $('selection'),
            msg('The decoder reached the end of the input.', 'Der Dekoder hat das Ende der Eingabe erreicht.')
        );
    }
    const initial = diagnostics[0]?.byteOffset;
    drawPage(0);
    setText($('selection'), msg('No byte selected.', 'Kein Byte ausgewählt.'));
    const first = dump.querySelector('button');
    if (first) first.tabIndex = 0;
    // Keep keyboard focus in the editor until the user explicitly follows a diagnostic.
    if (changed !== null) selectByte(changed);
    else if (!comparison && initial != null) {
        if (initial === bytes.length) showEnd();
        else selectByte(initial);
    }
    return jump;
}
