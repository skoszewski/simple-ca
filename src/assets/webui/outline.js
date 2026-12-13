// The outline of a guide, its links to the headings of the page in the navs "On this page", marks the
// link of the section in view: the last heading above the top quarter of the window, or the last
// heading once the page is scrolled to its end. The marked link is kept in view in a nav that scrolls.
const outlineLinks = [...document.querySelectorAll('nav[aria-label="On this page"] a[href^="#"]')];
const outlineHeadings = [...new Set(outlineLinks.map((link) => link.hash.slice(1)))]
  .map((id) => document.getElementById(id))
  .filter((heading) => heading);
let outlineCurrent = null;
let outlinePending = false;
const outlineMark = () => {
  outlinePending = false;
  const line = window.innerHeight / 4;
  let current = null;
  for (const heading of outlineHeadings) {
    if (heading.getBoundingClientRect().top > line) {
      break;
    }
    current = heading;
  }
  const end = document.documentElement;
  if (outlineHeadings.length && window.innerHeight + window.scrollY >= end.scrollHeight - 2) {
    current = outlineHeadings[outlineHeadings.length - 1];
  }
  const id = current ? current.id : null;
  if (id === outlineCurrent) {
    return;
  }
  outlineCurrent = id;
  for (const link of outlineLinks) {
    const marked = link.hash.slice(1) === id;
    link.classList.toggle("font-semibold", marked);
    link.classList.toggle("text-ink", marked);
    link.classList.toggle("text-link", !marked);
    if (marked) {
      link.setAttribute("aria-current", "location");
      const nav = link.closest("nav");
      const top = link.getBoundingClientRect().top - nav.getBoundingClientRect().top + nav.scrollTop;
      if (top < nav.scrollTop || top + link.offsetHeight > nav.scrollTop + nav.clientHeight) {
        nav.scrollTop = top - nav.clientHeight / 2;
      }
    } else {
      link.removeAttribute("aria-current");
    }
  }
};
const outlineSchedule = () => {
  if (!outlinePending) {
    outlinePending = true;
    requestAnimationFrame(outlineMark);
  }
};
window.addEventListener("scroll", outlineSchedule, { passive: true });
window.addEventListener("resize", outlineSchedule);
outlineMark();
