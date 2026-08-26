// ============================================================
// CODEDOCTOR AI - FRONTEND
// ============================================================


// ============================================================
// GLOBAL DATA
// ============================================================

let latestReport = null;


// ============================================================
// GET ELEMENTS
// ============================================================

const codeEditor = document.getElementById("code");
const languageSelector = document.getElementById("language");

const resultsSection = document.getElementById("results");

const scoreElement = document.getElementById("score");
const criticalElement = document.getElementById("critical");
const highElement = document.getElementById("high");
const totalElement = document.getElementById("total");

const summaryElement = document.getElementById("summary");
const findingsElement = document.getElementById("findings");

const fixButton = document.getElementById("fixCodeBtn");

const correctedSection =
    document.getElementById("correctedSection");

const correctedCodeElement =
    document.getElementById("correctedCode");

const copyCodeButton =
    document.getElementById("copyCodeBtn");


// ============================================================
// DIAGNOSE CODE
// ============================================================

async function diagnoseCode() {

    const code = codeEditor.value.trim();

    const language = languageSelector.value;


    // --------------------------------------------------------
    // EMPTY CODE
    // --------------------------------------------------------

    if (!code) {

        alert("Please paste your code first.");

        return;
    }


    // --------------------------------------------------------
    // BUTTON
    // --------------------------------------------------------

    const diagnoseButton =
        document.querySelector(".diagnose-button");

    if (diagnoseButton) {

        diagnoseButton.disabled = true;

        diagnoseButton.innerText =
            "🤖 Analyzing Code...";
    }


    try {

        // ----------------------------------------------------
        // SEND TO BACKEND
        // ----------------------------------------------------

        const response = await fetch(
            "/diagnose",
            {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({

                    code: code,

                    language: language

                })

            }
        );


        const data = await response.json();


        // ----------------------------------------------------
        // ERROR
        // ----------------------------------------------------

        if (!response.ok || !data.success) {

            throw new Error(
                data.error ||
                "Unable to analyze the code."
            );
        }


        // ----------------------------------------------------
        // SAVE REPORT
        // ----------------------------------------------------

        latestReport = data;


        // ----------------------------------------------------
        // SHOW RESULTS
        // ----------------------------------------------------

        displayDiagnosis(data);


    } catch (error) {

        console.error(error);

        alert(
            "Diagnosis Error:\n" +
            error.message
        );

    } finally {

        if (diagnoseButton) {

            diagnoseButton.disabled = false;

            diagnoseButton.innerText =
                "🩺 Diagnose My Code";
        }
    }
}


// ============================================================
// DISPLAY DIAGNOSIS
// ============================================================

function displayDiagnosis(data) {

    // --------------------------------------------------------
    // SHOW RESULTS SECTION
    // --------------------------------------------------------

    if (resultsSection) {

        resultsSection.classList.remove("hidden");

        resultsSection.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });
    }


    // --------------------------------------------------------
    // SCORE
    // --------------------------------------------------------

    const score =
        Number(data.score ?? 0);

    if (scoreElement) {

        scoreElement.innerText =
            score;
    }


    // --------------------------------------------------------
    // FINDINGS
    // --------------------------------------------------------

    const findings =
        Array.isArray(data.findings)
            ? data.findings
            : [];


    // --------------------------------------------------------
    // COUNTS
    // --------------------------------------------------------

    const criticalCount =
        findings.filter(
            item => item.severity === "Critical"
        ).length;


    const highCount =
        findings.filter(
            item => item.severity === "High"
        ).length;


    if (criticalElement) {

        criticalElement.innerText =
            criticalCount;
    }


    if (highElement) {

        highElement.innerText =
            highCount;
    }


    if (totalElement) {

        totalElement.innerText =
            findings.length;
    }


    // --------------------------------------------------------
    // SUMMARY
    // --------------------------------------------------------

    if (summaryElement) {

        let summary =
            data.summary ||
            "Code analysis completed.";

        if (data.ai_available === false) {

            summary +=
                " AI analysis is currently unavailable; " +
                "the displayed findings are from static analysis.";
        }

        summaryElement.innerText =
            "💡 " + summary;
    }


    // --------------------------------------------------------
    // FINDINGS
    // --------------------------------------------------------

    displayFindings(findings);


    // --------------------------------------------------------
    // AI CONFIDENCE
    // --------------------------------------------------------

    if (
        data.confidence !== null &&
        data.confidence !== undefined
    ) {

        showConfidence(
            data.confidence
        );
    }
}


// ============================================================
// DISPLAY FINDINGS
// ============================================================

function displayFindings(findings) {

    if (!findingsElement) {
        return;
    }


    // Clear previous findings

    findingsElement.innerHTML = "";


    // --------------------------------------------------------
    // NO ISSUES
    // --------------------------------------------------------

    if (findings.length === 0) {

        const successBox =
            document.createElement("div");

        successBox.className =
            "success-message";

        successBox.innerHTML = `
            <h3>🎉 No significant issues detected!</h3>

            <p>
                CodeDoctor AI did not find any
                major problems in this code.
            </p>
        `;

        findingsElement.appendChild(
            successBox
        );

        return;
    }


    // --------------------------------------------------------
    // FINDINGS
    // --------------------------------------------------------

    findings.forEach(
        (finding, index) => {

            const card =
                document.createElement("div");

            card.className =
                "finding-card";


            // Severity

            const severity =
                finding.severity ||
                "Medium";


            const icon =
                getSeverityIcon(
                    severity
                );


            // Safe values

            const title =
                escapeHTML(
                    finding.title ||
                    "Issue detected"
                );


            const description =
                escapeHTML(
                    finding.description ||
                    "No description available."
                );


            const recommendation =
                escapeHTML(
                    finding.recommendation ||
                    "Review this section of the code."
                );


            const category =
                escapeHTML(
                    finding.category ||
                    "General"
                );


            const line =
                finding.line ||
                "N/A";


            card.innerHTML = `

                <div class="finding-header">

                    <strong>
                        ${icon}
                        ${escapeHTML(severity)}
                    </strong>

                    <span>
                        Line ${line}
                    </span>

                </div>


                <h3>
                    ${title}
                </h3>


                <p>
                    <strong>Category:</strong>
                    ${category}
                </p>


                <p>
                    <strong>Problem:</strong>
                    ${description}
                </p>


                <p>
                    <strong>Recommended Fix:</strong>
                    ${recommendation}
                </p>

            `;


            findingsElement.appendChild(
                card
            );
        }
    );
}


// ============================================================
// SEVERITY ICON
// ============================================================

function getSeverityIcon(severity) {

    switch (severity) {

        case "Critical":
            return "🔴";

        case "High":
            return "🟠";

        case "Medium":
            return "🟡";

        case "Low":
            return "🔵";

        default:
            return "⚪";
    }
}


// ============================================================
// FIX CODE
// ============================================================

if (fixButton) {

    fixButton.addEventListener(
        "click",
        async function () {

            const code =
                codeEditor.value.trim();


            const language =
                languageSelector.value;


            // ------------------------------------------------
            // EMPTY CODE
            // ------------------------------------------------

            if (!code) {

                alert(
                    "Please paste your code first."
                );

                return;
            }


            // ------------------------------------------------
            // BUTTON
            // ------------------------------------------------

            fixButton.disabled = true;

            fixButton.innerText =
                "🤖 CodeDoctor is fixing...";


            try {

                const response =
                    await fetch(
                        "/fix",
                        {

                            method: "POST",

                            headers: {
                                "Content-Type":
                                    "application/json"
                            },

                            body: JSON.stringify({

                                code: code,

                                language: language

                            })

                        }
                    );


                const data =
                    await response.json();


                // ------------------------------------------------
                // ERROR
                // ------------------------------------------------

                if (
                    !response.ok ||
                    !data.success
                ) {

                    throw new Error(
                        data.error ||
                        "Unable to fix the code."
                    );
                }


                // ------------------------------------------------
                // SHOW CORRECTED CODE
                // ------------------------------------------------

                showCorrectedCode(
                    data.corrected_code
                );


            } catch (error) {

                console.error(error);

                alert(
                    "Fix Error:\n" +
                    error.message
                );

            } finally {

                fixButton.disabled = false;

                fixButton.innerText =
                    "🛠️ Fix My Code";
            }

        }
    );
}


// ============================================================
// SHOW CORRECTED CODE
// ============================================================

function showCorrectedCode(code) {

    if (!correctedSection ||
        !correctedCodeElement) {

        return;
    }


    correctedCodeElement.textContent =
        code || "No corrected code returned.";


    correctedSection.style.display =
        "block";


    correctedSection.scrollIntoView({
        behavior: "smooth",
        block: "center"
    });
}


// ============================================================
// COPY CORRECTED CODE
// ============================================================

if (copyCodeButton) {

    copyCodeButton.addEventListener(
        "click",
        async function () {

            const code =
                correctedCodeElement.textContent;


            if (!code) {

                return;
            }


            try {

                await navigator.clipboard.writeText(
                    code
                );


                copyCodeButton.innerText =
                    "✅ Copied!";


                setTimeout(
                    function () {

                        copyCodeButton.innerText =
                            "📋 Copy Corrected Code";

                    },
                    1500
                );


            } catch (error) {

                alert(
                    "Could not copy the code."
                );
            }

        }
    );
}


// ============================================================
// DOWNLOAD REPORT
// ============================================================

function downloadReport() {

    if (!latestReport) {

        alert(
            "Please diagnose your code first."
        );

        return;
    }


    const report =
        JSON.stringify(
            latestReport,
            null,
            4
        );


    const blob =
        new Blob(
            [report],
            {
                type: "application/json"
            }
        );


    const url =
        URL.createObjectURL(
            blob
        );


    const link =
        document.createElement("a");


    link.href = url;

    link.download =
        "codedoctor_report.json";


    document.body.appendChild(
        link
    );


    link.click();


    document.body.removeChild(
        link
    );


    URL.revokeObjectURL(
        url
    );
}


// ============================================================
// AI CONFIDENCE
// ============================================================

function showConfidence(confidence) {

    const existing =
        document.getElementById(
            "aiConfidence"
        );


    if (existing) {

        existing.remove();
    }


    const confidenceBox =
        document.createElement("div");


    confidenceBox.id =
        "aiConfidence";


    let value =
        Number(confidence);


    // Handle 0.0 - 1.0

    if (value <= 1) {

        value *= 100;
    }


    value =
        Math.round(
            Math.max(
                0,
                Math.min(
                    100,
                    value
                )
            )
        );


    confidenceBox.innerHTML = `

        🤖 AI Confidence:
        <strong>${value}%</strong>

    `;


    if (summaryElement) {

        summaryElement.appendChild(
            confidenceBox
        );
    }
}


// ============================================================
// HTML ESCAPE
// ============================================================

function escapeHTML(value) {

    return String(value)

        .replace(
            /&/g,
            "&amp;"
        )

        .replace(
            /</g,
            "&lt;"
        )

        .replace(
            />/g,
            "&gt;"
        )

        .replace(
            /"/g,
            "&quot;"
        )

        .replace(
            /'/g,
            "&#039;"
        );
}


// ============================================================
// LANGUAGE CHANGE
// ============================================================

if (languageSelector) {

    languageSelector.addEventListener(
        "change",
        function () {

            // Hide old corrected code
            // when language changes

            if (correctedSection) {

                correctedSection.style.display =
                    "none";
            }

            if (resultsSection) {

                resultsSection.classList.add(
                    "hidden"
                );
            }

        }
    );
}