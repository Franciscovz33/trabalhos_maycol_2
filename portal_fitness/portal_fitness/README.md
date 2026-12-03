# Portal Fitness — Saúde & Bem-Estar

Aplicação Flask em português com calculadora de IMC, cadastro/login, perfil, edição,
exclusão lógica e painel administrativo. Os usuários ficam em `data/database.json`.

## Executar localmente

1. Instale Python 3.10 ou superior.
2. Crie e ative um ambiente virtual:
   - Windows: `py -m venv .venv` e `.venv\\Scripts\\activate`
   - Linux/macOS: `python3 -m venv .venv` e `source .venv/bin/activate`
3. Instale dependências: `pip install -r requirements.txt`
4. Copie `.env.example` para `.env`.
5. Troque `SECRET_KEY` por uma chave aleatória longa. Gere uma com:
   `python -c "import secrets; print(secrets.token_hex(32))"`
6. Defina `ADMIN_EMAIL` e `ADMIN_PASSWORD` para criar o primeiro administrador.
7. Inicie: `python app.py`
8. Abra `http://127.0.0.1:5000`.

## Recursos

- IMC calculado em kg/m² com classificação orientativa.
- Cadastro público cria somente usuários comuns.
- Senhas armazenadas com `pbkdf2:sha256`; nunca são exibidas.
- Sessão Flask assinada e cookie HttpOnly/SameSite.
- `@login_required` retorna HTTP 401 e `@admin_required` retorna HTTP 403.
- Exclusão lógica (`excluido=true`), sem apagar o registro.
- Administrador pode criar usuários, alterar função, excluir e reativar contas.
- Foto de perfil opcional em `static/uploads/` (PNG/JPG/JPEG/WEBP, até 3 MB).

## Observações importantes antes de publicar

Este projeto é uma base didática/local. Para produção, acrescente proteção CSRF
(ex.: Flask-WTF), limitação de tentativas de login, HTTPS com `COOKIE_SECURE=true`,
backup do JSON e um banco de dados transacional. O JSON é adequado para demonstração
e uso local pequeno, não para múltiplos processos/servidores concorrentes. Não use
`FLASK_DEBUG=true` em produção.
