document.addEventListener("DOMContentLoaded", async () => {
  const apiBox = document.getElementById("mock-api-output");
  if (!apiBox) return;
  try {
    const res = await fetch("/api/mock-data");
    const data = await res.json();
    apiBox.textContent = JSON.stringify(data);
  } catch (err) {
    apiBox.textContent = "Failed to load mock API";
  }
});

