const button = document.getElementById("themeToggle");

fetch(
    "https://api.github.com/repos/IndustryBestPractice/ExAMIn"
)
.then(r => r.json())
.then(data => {

    document.getElementById("stars").textContent =
        data.stargazers_count;

    document.getElementById("forks").textContent =
        data.forks_count;

    document.getElementById("watchers").textContent =
        data.subscribers_count;

    document.getElementById("issues").textContent =
        data.open_issues_count;

})
.catch(() => {});

const observer = new IntersectionObserver(
    entries => {

        entries.forEach(entry => {

            if (entry.isIntersecting) {
                entry.target.classList.add("show");
            }

        });

    },
    { threshold: 0.15 }
);

const screenshots =
    document.querySelectorAll(".screenshot-carousel img");

let currentShot = 0;

setInterval(() => {

    screenshots[currentShot]
        .classList.remove("active");

    currentShot =
        (currentShot + 1) %
        screenshots.length;

    screenshots[currentShot]
        .classList.add("active");

}, 5000);

document.querySelectorAll(".reveal").forEach(el => {
    observer.observe(el);
});

const storedTheme = localStorage.getItem("theme");

if (storedTheme) {
    document.documentElement.setAttribute("data-theme", storedTheme);
}

button.addEventListener("click", () => {

    const current =
        document.documentElement.getAttribute("data-theme");

    const next =
        current === "dark"
            ? "light"
            : "dark";

    document.documentElement.setAttribute("data-theme", next);

    localStorage.setItem("theme", next);

    button.textContent =
        next === "dark"
            ? "☀️"
            : "🌙";
});
