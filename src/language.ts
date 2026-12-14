import { msg, preferredLanguage, type Language, type Message } from './i18n.ts';

const preference = 'mcbor.language';
let language: Language = 'en';

// Bind only the specific text or attribute we own. Changing language must not
// restart verification, replace controls, or reinterpret document content.
const bindings = new WeakMap<Element, Map<string, Message>>();

export function setText(element: Element, value: string | Message, attribute = '') {
    let entries = bindings.get(element);
    if (typeof value !== 'string') {
        if (!entries) {
            entries = new Map();
            bindings.set(element, entries);
            element.setAttribute('data-localized', '');
        }
        entries.set(attribute, value);
    } else entries?.delete(attribute);
    const text = typeof value === 'string' ? value : value[language];
    if (attribute) element.setAttribute(attribute, text);
    else element.textContent = text;
}

export function refreshLanguage(root: ParentNode) {
    for (const element of root.querySelectorAll('[data-localized]')) {
        bindings.get(element)?.forEach((value, attribute) => setText(element, value, attribute));
    }
}

export function initLanguage() {
    const select = document.querySelector<HTMLSelectElement>('#language')!;
    let saved = null;
    try {
        saved = localStorage.getItem(preference);
    } catch {
        // Storage is optional, e.g. when embedded in a restricted frame.
    }
    language = preferredLanguage(saved, navigator.languages);
    select.value = document.documentElement.lang = language;
    for (const attribute of ['', 'aria-label', 'placeholder', 'content']) {
        const marker = attribute ? 'data-de-' + attribute : 'data-de';
        for (const element of document.querySelectorAll('[' + marker + ']')) {
            const en = attribute ? element.getAttribute(attribute)! : element.textContent.trim();
            setText(element, msg(en, element.getAttribute(marker)!), attribute);
        }
    }
    select.onchange = () => {
        language = select.value === 'de' ? 'de' : 'en';
        document.documentElement.lang = language;
        refreshLanguage(document);
        try {
            localStorage.setItem(preference, language);
        } catch {
            // The selected language still applies to this page.
        }
    };
}
