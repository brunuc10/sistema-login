# Sistema de Login

Sistema de autenticação completo com **cadastro**, **login** e **logout**,
feito só com a biblioteca padrão do Python — sem instalar nada.

## Como rodar

Requer Python 3.10 ou mais novo.

```bash
python3 app.py
```

Depois abra <http://127.0.0.1:8000> no navegador:

| Rota         | O que é                                          |
| ------------ | ------------------------------------------------ |
| `/cadastro`  | Criar conta (nome, e-mail e senha)               |
| `/login`     | Entrar                                           |
| `/dashboard` | Página protegida, só para quem está logado       |
| logout       | Botão "Sair" no dashboard — encerra a sessão     |

## Organização do código

```
sistema-login/
├── app.py            # Servidor HTTP, rotas, telas e autenticação
├── static/
│   ├── style.css     # Visual das telas
│   └── app.js        # Mostrar/ocultar senha, conferência da confirmação
└── tests/
    └── test_app.py   # Senhas, validação de cadastro e sessões
```

## Como funciona

- **Banco de dados:** SQLite (`data/app.db`, criado automaticamente).
- **Senhas:** nunca salvas em texto puro — hash PBKDF2-HMAC-SHA256 com salt
  aleatório por usuário.
- **Sessão:** token aleatório em cookie `HttpOnly` + `SameSite=Lax`; no banco
  fica só o hash do token, com validade de 7 dias. O logout apaga a sessão
  no servidor.
- **CSRF:** todo formulário leva um token conferido no servidor.
- **Validações:** e-mail válido, senha com no mínimo 8 caracteres, confirmação
  de senha e e-mail único por conta.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

## Configuração (variáveis de ambiente)

| Variável        | Padrão        | Para quê                                |
| --------------- | ------------- | --------------------------------------- |
| `HOST`          | `127.0.0.1`   | Endereço em que o servidor escuta       |
| `PORT`          | `8000`        | Porta                                   |
| `DATABASE_PATH` | `data/app.db` | Onde fica o banco SQLite                |
| `COOKIE_SECURE` | _(desligado)_ | `1` para cookie só via HTTPS (produção) |

> Para colocar no ar de verdade, rode atrás de HTTPS e defina
> `COOKIE_SECURE=1`.
