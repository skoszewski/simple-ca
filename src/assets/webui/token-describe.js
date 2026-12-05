// The page "Describe a token" of serve, after picker.js: the token of the form is described at
// /api/token-describe, and its attributes, with the CA that signed it, or the error are shown above
// the form.
{
  const $ = (id) => document.getElementById(id);
  $("describe").addEventListener("submit", async (event) => {
    event.preventDefault();
    $("error").classList.add("hidden");
    $("described").classList.add("hidden");
    let answer = {};
    try {
      const response = await fetch("/api/token-describe", { method: "POST",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: $("token").value }) });
      answer = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(answer.error || response.statusText);
      }
    } catch (error) {
      $("error").textContent = error.message;
      $("error").classList.remove("hidden");
      return;
    }
    // A refused token has only what its JWT holds.
    const refused = answer.status === "refused";
    const attributes = tokenAttributes(answer.token, !refused);
    if (refused) {
      attributes[1][1] = "refused: the token was renewed, revoked or removed";
    }
    $("ca").textContent = `A token of the ${answer.ca ? "issuing CA " + answer.ca : "root CA"}, ${answer.subject}:`;
    $("attributes").replaceChildren(...attributes.flatMap(([label, value]) => [
      element("dt", { className: "text-muted", textContent: label }),
      element("dd", { className: "break-all", textContent: value })]));
    $("described").classList.remove("hidden");
  });
}
