# PatchLint

PatchLint — практичный аудитор безопасности веб-приложений для локальной
разработки, staging и CI/CD. Он проверяет security headers, утечки файлов,
API-схемы и debug-трейсы, а затем показывает доказательства и готовые
рецепты исправления.

Основная документация находится в [README.md](README.md). Проект выпускается
под лицензией MIT. Перед проверкой общих или production-систем прочитайте
[SECURITY.md](SECURITY.md).

```bash
python -m pip install patchlint
patchlint https://staging.example.com --fail-on HIGH -f json -o audit.json
```

PatchLint принимает только HTTP(S), запрещает credentials внутри URL, ограничивает
concurrency и timeout и не следует редиректам на другой origin. Rust security
core находится в [rust/patchlint-core](rust/patchlint-core).
