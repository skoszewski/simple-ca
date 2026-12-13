// The times of the pages of serve, loaded in the head: shown in the local time zone of the browser.

// time returns a time of the API as YYYY-MM-DD HH:MM:SS and the short name of the time zone of the
// browser at that time.
function time(value) {
  const date = new Date(value);
  const pad = (n) => String(n).padStart(2, "0");
  const zone = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" }).formatToParts(date)
    .find((part) => part.type === "timeZoneName");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} `
    + `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}` + (zone ? " " + zone.value : "");
}

// Each time element of a page with a datetime shows that time in the local time zone.
document.addEventListener("DOMContentLoaded", () => {
  for (const element of document.querySelectorAll("time[datetime]")) {
    element.textContent = time(element.dateTime);
  }
});
