/**
 * The exhibit strip: one jump link per exhibit, numbered 01 to 09, Challenge last.
 *
 * Most links are plain in-page anchors. Four exhibits are panels of the tab group
 * further down (Ed25519 vs ECDSA, The Math, Pitfalls & ZIP215, Where It's Used),
 * and a hidden panel is not a place the browser can scroll to. A link to one of
 * those therefore opens its tab through the tab's own click handler (so the tab
 * semantics stay in one place, src/ui.ts), moves focus to that tab, and brings
 * the top of the tab group just under the sticky top bar. The same happens when
 * the page is opened, or its history traversed, with such a panel in the URL.
 *
 * The link of the exhibit being read carries aria-current="true": the exhibit
 * whose top most recently passed the line under the top bar, and for the tab
 * group the tab that is open.
 */

export function mountExhibitStrip(): void {
  const strip = document.querySelector<HTMLElement>('nav.exhibit-strip');
  if (!strip) return;
  const links = Array.from(strip.querySelectorAll<HTMLAnchorElement>('a.exhibit-strip-item[href^="#"]'));
  if (links.length === 0) return;

  const byHash = (hash: string): HTMLElement | null =>
    hash.length > 1 ? document.getElementById(decodeURIComponent(hash.slice(1))) : null;
  const tabFor = (panel: HTMLElement): HTMLButtonElement | null =>
    panel.getAttribute('role') === 'tabpanel'
      ? document.querySelector<HTMLButtonElement>(`[role="tab"][aria-controls="${CSS.escape(panel.id)}"]`)
      : null;
  // Where the reader lands for a tab panel: the tab group, so its tabs stay in view.
  const landingOf = (target: HTMLElement): HTMLElement =>
    tabFor(target) ? (target.closest<HTMLElement>('.info-panel') ?? target) : target;

  const update = (): void => {
    const bar = document.querySelector<HTMLElement>('.cl-topbar');
    const line = (bar ? bar.getBoundingClientRect().bottom : 0) + 24;
    let current: HTMLAnchorElement | null = null;
    let currentTop = -Infinity;
    for (const link of links) {
      const target = byHash(link.hash);
      if (!target || target.hidden) continue;
      const top = landingOf(target).getBoundingClientRect().top;
      if (top > line) continue;
      // Key Forge, Sign and Verify share one row on a desktop. Within one row the
      // link the reader followed (the URL's hash) stands for it, else the first.
      const sameRow = current !== null && Math.abs(top - currentTop) < 1;
      if (sameRow ? link.hash === location.hash : top > currentTop) {
        current = link;
        currentTop = top;
      }
    }
    for (const link of links) {
      if (link === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
  };

  /** Opens the tab whose panel the hash names. Returns false for any other hash. */
  const openTabFor = (hash: string): boolean => {
    const panel = byHash(hash);
    const tab = panel ? tabFor(panel) : null;
    if (!panel || !tab) return false;
    if (tab.getAttribute('aria-selected') !== 'true') tab.click();
    else tab.focus({ preventScroll: true });
    landingOf(panel).scrollIntoView({ block: 'start' });
    update();
    return true;
  };

  for (const link of links) {
    link.addEventListener('click', (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0) return;
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const target = byHash(link.hash);
      if (!target || !tabFor(target)) return;
      event.preventDefault();
      if (location.hash !== link.hash) history.pushState(null, '', link.hash);
      openTabFor(link.hash);
    });
  }

  window.addEventListener('hashchange', () => {
    // A jump within the row in view scrolls nothing, so no scroll event follows.
    if (!openTabFor(location.hash)) update();
  });
  // Browsers fire scroll at most once per frame, so update needs no throttle.
  window.addEventListener('scroll', update, { passive: true });
  window.addEventListener('resize', update);
  // Switching tabs inside the tab group (click, arrow keys, Home, End) changes
  // which strip link stands for it: watch the panels themselves being shown.
  const watched = new MutationObserver(update);
  for (const link of links) {
    const target = byHash(link.hash);
    if (target && tabFor(target)) watched.observe(target, { attributes: true, attributeFilter: ['hidden'] });
  }

  // Opened with a tab panel in the URL: open that tab now. The browser scrolls to
  // a URL fragment again while the page loads, which would leave the panel's tabs
  // out of view, so land on the tab group once more after the load.
  if (openTabFor(location.hash)) {
    if (document.readyState !== 'complete') {
      window.addEventListener(
        'load',
        () => requestAnimationFrame(() => {
          const panel = byHash(location.hash);
          if (panel && tabFor(panel)) landingOf(panel).scrollIntoView({ block: 'start' });
        }),
        { once: true },
      );
    }
  } else {
    update();
  }
}
