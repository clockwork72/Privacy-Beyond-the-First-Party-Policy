# Optional local inference

The CPU review needs no model. For exploratory runs, use a local OpenAI-compatible chat server. The paper used Gemma 4 31B for extraction and GPT-OSS-20B for corpus verification. The one-server example below tests the interface with a model of your choice. It does not reproduce the original model allocation, timing, or model outputs.

1. Run the CPU review once to generate `out/synthetic.json`.
2. Start a compatible model server on loopback. If you already use llama.cpp, set `MODEL` to a supported GGUF repository and quantization, then run `bash code/llm_serving/serve_llamacpp.sh`. The helper downloads the selected model and uses the alias `local-model`. Check the model's terms and hardware needs before starting it. Set `CTX`, `SLOTS` and `PORT` as needed.
3. Run from the project root with the Python environment activated.

```bash
python code/scripts/run_pipeline.py pair \
  --website data/raw/synthetic/harborandpine_example__retargo_example__fp.txt \
  --vendor data/raw/synthetic/harborandpine_example__retargo_example__tp.txt \
  --vendor-name Retargo --pair-id harborandpine --output out/sample
python code/scripts/run_benchmark.py long --model local-model --runs 1 \
  --base-url http://127.0.0.1:8080/v1 --out out/bench
```

The first command uses the archived corpus pipeline. Configure the two endpoints separately with LLAMACPP_BASE_URL, LLAMACPP_MODEL_NAME, VERIFIER_BASE_URL and VERIFIER_MODEL_NAME if necessary. The default for both is http://127.0.0.1:8080/v1 with the alias local-model. Place local overrides in the shell or in code/.env before starting the client.

The second command sends one combined prompt per pair. The default inputs are short invented policies. Pass `--manifest` pointing to a file in the format of `out/synthetic.json` to use other inputs you are allowed to process. Paths are relative to the working directory. Use `--runs 3` for three requests per pair. The client saves parsed responses and retries failed requests when restarted. Its score subcommand reports parse coverage only. Published F1 checks use the saved scored counts in the data release. Keep local inputs and outputs private.

The historical corpus extraction prompt is exposed by `code/prompts/unified_prompts.py`. The direct comparison prompt is in `code/scripts/direct.py`.

For Table 7, the plain-text templates in `code/prompts` use spaced double hyphens for readability. Use `load_evaluation_prompt("prompt_2026-11-06-a.txt")` in the same registry to recover the exact model inputs, including the original punctuation. The other two filenames are `exhaustion_prompt.txt` and `reflection_prompt.txt`.
