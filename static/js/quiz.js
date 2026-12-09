(function () {
  "use strict";

  const form = document.getElementById("quiz-form");
  if (!form) return;

  const total = form.querySelectorAll(".question-card").length;
  const progressText = document.getElementById("quiz-progress-text");
  const progressBar = document.getElementById("quiz-progress-bar");
  const submitCount = document.getElementById("quiz-submit-count");
  const submitButton = document.getElementById("quiz-submit");
  const cards = Array.from(form.querySelectorAll(".question-card"));

  function updateProgress() {
    let answered = 0;
    cards.forEach(function (card) {
      if (card.querySelector("input[type=radio]:checked")) answered += 1;
    });
    const percent = total ? Math.round((answered / total) * 100) : 0;
    if (progressText) progressText.textContent = answered + "/" + total + " terjawab";
    if (submitCount) submitCount.textContent = answered + "/" + total;
    if (progressBar) progressBar.style.width = percent + "%";
  }

  form.addEventListener("change", updateProgress);
  updateProgress();

  form.addEventListener("submit", function (event) {
    const answered = cards.filter(function (card) {
      return card.querySelector("input[type=radio]:checked");
    }).length;
    if (answered < total) {
      const proceed = window.confirm(
        "Masih ada " + (total - answered) + " soal yang belum dijawab. " +
        "Jawaban yang kosong akan dinilai salah. Kirim sekarang?"
      );
      if (!proceed) {
        event.preventDefault();
        return;
      }
    }
    if (submitButton) {
      submitButton.disabled = true;
      submitButton.textContent = "Mengirim…";
    }
  });
})();
