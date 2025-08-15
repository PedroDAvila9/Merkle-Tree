
# Merkle Demo (Go)

Pequena biblioteca didática para Árvores de Merkle + CLI de demonstração.

## Requisitos
- Go 1.21+

## Rodando o demo

```bash
cd cmd/demo
go run .
```

### Opções
- `-index <n>`: índice da transação para gerar prova (default: 1)
- `-bitcoin`: usa double-SHA256 (estilo Bitcoin) no par e nas folhas
- `-no-dup`: não duplica a última folha quando número ímpar (por padrão, duplica)

Exemplos:
```bash
# Padrão: sha256 simples + duplicação da última folha
go run . -index 2

# Modo Bitcoin: double SHA-256 + duplicação da última folha
go run . -bitcoin -index 3

# Sem duplicação (apenas para fins didáticos, não é o comportamento do Bitcoin)
go run . -no-dup
```
