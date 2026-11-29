# Milestone 1 results

The November 28–29, 2026 milestone evaluated a frozen set of 208 synthetic finding/advisory bundles. The platform judge graded model answers using the task rubric. The offline runner evaluated the quantized GGUFs by comparing their output fields with the reference JSON.

| Model | Platform judge score | Platform reference-free score | Evidence |
| --- | ---: | ---: | --- |
| Base Qwen3.5-2B | 0.4880 | 0.5180 | [2B base and tuned metrics](metrics/student-2b-it1.json) |
| Tuned Qwen3.5-2B, iteration 1 | 0.8606 | 0.8510 | [2B run](metrics/student-2b-it1.json) |
| Base Qwen3.5-4B | 0.7272 | 0.7296 | [4B base and tuned metrics](metrics/student-4b-it2.json) |
| Tuned Qwen3.5-4B, iteration 2 | 0.9014 | 0.9495 | [4B run](metrics/student-4b-it2.json) |
| Teacher, round 2 mean | 0.8906 | 0.9441 | [First run](metrics/teacher-r2-run-1.json) · [Second run](metrics/teacher-r2-run-2.json) |

## Recorded offline results

Both Q4_K_M exports ran on a 16 GB Apple M5. Exact structural match requires the applicability label, the set of evidence IDs and the normalized set of missing facts to agree with the reference. An answer can have valid JSON and cite real snippet IDs yet reach the wrong conclusion.

| Export | Schema valid | Correct applicability | Exact structural match | Cases with invented IDs | p50 / p95 latency |
| --- | ---: | ---: | ---: | ---: | --- |
| 4B iteration 2 | 208/208 | 190/208 | 121/208 | 0 | 1,605 / 2,341 ms |
| 2B iteration 1 | 208/208 | 179/208 | 101/208 | 0 | 489 / 789 ms |

The 4B SLM ID is `2865a627-f880-4121-b400-080236f3f24b`. The 2B SLM ID is `86ea4a59-06cc-4c00-8eb5-271d56b7e87a` and its GGUF SHA-256 is `bad539576f75b67335d76b7e7c6e1ab8a6f8ae85164419d5cebb9d4bf3a8326e`. These measurements cover the three-field extractor. End-to-end latency, analyst usability and connected review quality require separate evaluation. [Reproduction guide](README.md)

## Submission verification

On November 29, the portable runner reproduced the 4B results from a temporary copy of the curated model directory using the existing GGUF. It recorded 208 schema-valid outputs, 190 correct labels, 121 exact structural matches and zero cases with invented IDs. This run measured p50 of 1,006 ms and p95 of 1,380 ms. The frozen test file SHA-256 was `0346640ec6fd6059c8467f8b332cdbaf77dcfc8a3aa26a323c191b7abb6c0fb1`. An authenticated download of the winning SLM also returned an archive containing its adapter configuration and weights. The local inference run used the previously exported GGUF.
