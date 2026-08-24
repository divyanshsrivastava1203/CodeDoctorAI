let lastReport = null;


// =====================================================
// DIAGNOSE CODE
// =====================================================

async function diagnoseCode() {

    const button =
        document.querySelector(
            ".diagnose-button"
        );


    button.disabled = true;

    button.innerText =
        "🩺 Diagnosing...";


    const code =
        document.getElementById(
            "code"
        ).value;


    const language =
        document.getElementById(
            "language"
        ).value;


    const checks = {

        security:
            document.getElementById(
                "security"
            ).checked,

        bugs:
            document.getElementById(
                "bugs"
            ).checked,

        quality:
            document.getElementById(
                "quality"
            ).checked,

        performance:
            document.getElementById(
                "performance"
            ).checked
    };


    try {

        const response =
            await fetch(
                "/analyze",
                {

                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/json"
                    },

                    body: JSON.stringify({

                        code: code,

                        language: language,

                        checks: checks

                    })

                }
            );


        const data =
            await response.json();


        if (!response.ok) {

            throw new Error(
                data.error ||
                "Analysis failed"
            );

        }


        lastReport = data;


        displayResults(data);


    }

    catch (error) {

        alert(
            error.message
        );

    }

    finally {

        button.disabled = false;

        button.innerText =
            "🩺 Diagnose My Code";

    }

}


// =====================================================
// DISPLAY RESULTS
// =====================================================

function displayResults(data) {

    const results =
        document.getElementById(
            "results"
        );


    results.classList.remove(
        "hidden"
    );


    document.getElementById(
        "score"
    ).innerText =
        data.score;


    const critical =
        data.findings.filter(
            item =>
                item.severity ===
                "Critical"
        ).length;


    const high =
        data.findings.filter(
            item =>
                item.severity ===
                "High"
        ).length;


    document.getElementById(
        "critical"
    ).innerText =
        critical;


    document.getElementById(
        "high"
    ).innerText =
        high;


    document.getElementById(
        "total"
    ).innerText =
        data.findings.length;


    document.getElementById(
        "summary"
    ).innerText =
        "💡 " +
        data.summary;


    const findingsContainer =
        document.getElementById(
            "findings"
        );


    if (
        data.findings.length === 0
    ) {

        findingsContainer.innerHTML = `

            <div class="summary">

                🎉 CodeDoctor AI found
                no major issues!

            </div>

        `;

        return;

    }


    findingsContainer.innerHTML =
        data.findings
            .map(
                finding => `

        <div class="finding">

            <span
                class="severity
                ${finding.severity}"
            >

                ${finding.severity}

            </span>


            <span class="finding-title">

                ${escapeHTML(
                    finding.title
                )}

            </span>


            <div class="line">

                Line ${finding.line}
                •
                ${escapeHTML(
                    finding.category
                )}

            </div>


            <p>

                <b>
                    🩺 Diagnosis:
                </b>

                ${escapeHTML(
                    finding.description
                )}

            </p>


            <p>

                <b>
                    💊 Recommended Treatment:
                </b>

                ${escapeHTML(
                    finding.recommendation
                )}

            </p>

        </div>

        `
            )
            .join("");


    results.scrollIntoView({
        behavior: "smooth"
    });

}


// =====================================================
// DOWNLOAD REPORT
// =====================================================

function downloadReport() {

    if (!lastReport) {

        return;

    }


    const blob =
        new Blob(
            [
                JSON.stringify(
                    lastReport,
                    null,
                    2
                )
            ],
            {
                type:
                    "application/json"
            }
        );


    const url =
        URL.createObjectURL(
            blob
        );


    const link =
        document.createElement(
            "a"
        );


    link.href = url;

    link.download =
        "codedoctor_ai_report.json";


    link.click();


    URL.revokeObjectURL(
        url
    );

}


// =====================================================
// SECURITY: ESCAPE HTML
// =====================================================

function escapeHTML(value) {

    return String(value)
        .replace(
            /[&<>"']/g,
            function (character) {

                return {

                    "&": "&amp;",

                    "<": "&lt;",

                    ">": "&gt;",

                    '"': "&quot;",

                    "'": "&#039;"

                }[character];

            }
        );

}
const fixButton = document.getElementById("fixCodeBtn");

if (fixButton) {

    fixButton.addEventListener("click", async function () {

        const codeBox = document.getElementById("code");
        const languageBox = document.getElementById("language");

        const code = codeBox.value;
        const language = languageBox.value;

        if (!code.trim()) {
            alert("Please enter some code first.");
            return;
        }

        fixButton.disabled = true;
        fixButton.innerText = "⚡ Optimizing & Fixing...";

        try {

            const response = await fetch("/fix", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    code: code,
                    language: language
                })

            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(
                    data.error || "Unable to fix code."
                );
            }

            const correctedEl = document.getElementById("correctedCode");
            correctedEl.textContent = data.corrected_code;

            const sectionEl = document.getElementById("correctedSection");
            sectionEl.style.display = "block";

            if (data.score !== undefined && data.findings !== undefined) {
                lastReport = data;
                displayResults(data);
            }

            sectionEl.scrollIntoView({ behavior: "smooth" });

        } catch (error) {

            alert("Error: " + error.message);

        } finally {

            fixButton.disabled = false;
            fixButton.innerText = "⚡ Fix & Optimize Code (Big O)";

        }

    });

}


const applyButton = document.getElementById("applyCodeBtn");

if (applyButton) {

    applyButton.addEventListener("click", function () {

        const correctedCode =
            document.getElementById("correctedCode").textContent;

        const codeBox = document.getElementById("code");
        codeBox.value = correctedCode;

        if (lastReport) {
            displayResults(lastReport);
        }

        applyButton.innerText = "✅ Applied to Editor!";
        codeBox.scrollIntoView({ behavior: "smooth" });

        setTimeout(function () {

            applyButton.innerText = "📥 Apply to Editor";

        }, 1800);

    });

}


const copyButton = document.getElementById("copyCodeBtn");

if (copyButton) {

    copyButton.addEventListener("click", function () {

        const correctedCode =
            document.getElementById("correctedCode").textContent;

        navigator.clipboard.writeText(correctedCode);

        copyButton.innerText = "✅ Copied!";

        setTimeout(function () {

            copyButton.innerText = "📋 Copy Code";

        }, 1500);

    });

}