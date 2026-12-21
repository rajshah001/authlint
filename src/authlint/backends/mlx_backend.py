"""Apple Silicon MLX local inference backend with optional LoRA adapter loading."""

from __future__ import annotations

from pathlib import Path
from typing import Any

DEFAULT_MLX_MODEL = "mlx-community/Qwen2.5-Coder-3B-Instruct-4bit"

_MODEL_CACHE: dict[tuple[str, str | None], tuple[Any, Any]] = {}


class MLXBackend:
    """In-process cached MLX-LM backend for zero-egress Apple Silicon review."""

    def __init__(
        self,
        model_name: str = DEFAULT_MLX_MODEL,
        adapter_path: str | Path | None = None,
        max_tokens: int = 420,
        temperature: float = 0.0,
    ) -> None:
        self.model_name = model_name
        self.adapter_path = str(adapter_path) if adapter_path else None
        self.max_tokens = max_tokens
        self.temperature = temperature
        adapter_label = f"+{Path(self.adapter_path).name}" if self.adapter_path else ""
        self.model_label = f"mlx:{model_name.split('/')[-1]}{adapter_label}"

    def _ensure_loaded(self) -> tuple[Any, Any, Any, Any]:
        try:
            import mlx_lm
            from mlx_lm.sample_utils import make_sampler
        except ImportError as exc:
            raise RuntimeError(
                "mlx-lm is not installed. Install with: pip install 'authlint[mlx]'"
            ) from exc

        key = (self.model_name, self.adapter_path)
        if key not in _MODEL_CACHE:
            model, tokenizer = mlx_lm.load(
                self.model_name,
                adapter_path=self.adapter_path,
            )
            _MODEL_CACHE[key] = (model, tokenizer)
        model, tokenizer = _MODEL_CACHE[key]
        return model, tokenizer, mlx_lm.generate, make_sampler

    def review(self, system_prompt: str, user_prompt: str) -> str:
        model, tokenizer, generate_fn, make_sampler_fn = self._ensure_loaded()
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        if hasattr(tokenizer, "apply_chat_template") and getattr(tokenizer, "chat_template", None):
            prompt = tokenizer.apply_chat_template(
                messages,
                tokenize=False,
                add_generation_prompt=True,
            )
        else:
            prompt = f"System: {system_prompt}\n\nUser: {user_prompt}\n\nAssistant:"

        sampler = make_sampler_fn(temp=self.temperature)
        return str(
            generate_fn(
                model,
                tokenizer,
                prompt=prompt,
                max_tokens=self.max_tokens,
                sampler=sampler,
                verbose=False,
            )
        )
