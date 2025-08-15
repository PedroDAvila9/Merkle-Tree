package merkle

import (
	"crypto/sha256"
	"errors"
)

// Hasher define funções de hash de folha e par.
type Hasher interface {
	Leaf(data []byte) []byte
	Pair(left, right []byte) []byte
}

// SHA256Hasher: usa sha256 simples.
type SHA256Hasher struct{}

func (SHA256Hasher) Leaf(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}
func (SHA256Hasher) Pair(left, right []byte) []byte {
	sum := sha256.Sum256(append(left, right...))
	return sum[:]
}

// DoubleSHA256Hasher: usa double-SHA256 (estilo Bitcoin).
type DoubleSHA256Hasher struct{}

func doubleSHA256(b []byte) []byte {
	h1 := sha256.Sum256(b)
	h2 := sha256.Sum256(h1[:])
	return h2[:]
}
func (DoubleSHA256Hasher) Leaf(data []byte) []byte {
	return doubleSHA256(data)
}
func (DoubleSHA256Hasher) Pair(left, right []byte) []byte {
	buf := append(left, right...)
	return doubleSHA256(buf)
}

// ProofItem representa um irmão e sua direção no caminho até a raiz.
// Direction: 'L' (irmão à esquerda) ou 'R' (irmão à direita).
type ProofItem struct {
	Direction byte
	Sibling   []byte
}

// Root calcula a Merkle root de um conjunto de folhas (dados crus).
// Se dupLast for true, duplica a última folha quando o nível for ímpar (comportamento do Bitcoin).
func Root(leaves [][]byte, dupLast bool, h Hasher) []byte {
	lvl := make([][]byte, 0, len(leaves))
	for _, d := range leaves {
		lvl = append(lvl, h.Leaf(d))
	}
	if len(lvl) == 0 {
		// Raiz do conjunto vazio: hash de vazio (folha do vazio)
		empty := h.Leaf([]byte{})
		return empty
	}
	for len(lvl) > 1 {
		next := make([][]byte, 0, (len(lvl)+1)/2)
		n := len(lvl)
		for i := 0; i < n; i += 2 {
			left := lvl[i]
			var right []byte
			if i+1 < n {
				right = lvl[i+1]
			} else {
				if dupLast {
					right = left
				} else {
					// Sem duplicação: promove sozinho (menos comum, didático)
					next = append(next, left)
					continue
				}
			}
			next = append(next, h.Pair(left, right))
		}
		lvl = next
	}
	return lvl[0]
}

// Proof gera a prova para a folha em 'index'.
// Retorna: hash da folha, caminho de prova (lista de irmãos) e a raiz.
func Proof(leaves [][]byte, index int, dupLast bool, h Hasher) ([]byte, []ProofItem, []byte, error) {
	if index < 0 || index >= len(leaves) {
		return nil, nil, nil, errors.New("index fora do intervalo")
	}
	// Constrói níveis hash das folhas (hash nas folhas)
	level := make([][]byte, len(leaves))
	for i, d := range leaves {
		level[i] = h.Leaf(d)
	}
	proof := make([]ProofItem, 0, 32) // suficiente para conjuntos grandes
	pos := index
	curLevel := make([][]byte, len(level))
	copy(curLevel, level)

	for len(curLevel) > 1 {
		n := len(curLevel)
		// Precisamos saber quem é o irmão no nível *antes* de construir o próximo.
		var sibPos int
		var dir byte
		if pos%2 == 0 { // nó à esquerda
			if pos+1 < n {
				sibPos = pos + 1
				dir = 'R' // irmão à direita
			} else {
				if dupLast {
					sibPos = pos // o irmão é ele mesmo (duplicação)
					dir = 'R'
				} else {
					// Sem duplicação e sem irmão: não adiciona item de prova neste nível.
					dir = 0
				}
			}
		} else { // nó à direita
			sibPos = pos - 1
			dir = 'L' // irmão à esquerda
		}
		if dir != 0 {
			proof = append(proof, ProofItem{Direction: dir, Sibling: curLevel[sibPos]})
		}
		// Constrói próximo nível
		next := make([][]byte, 0, (n+1)/2)
		for i := 0; i < n; i += 2 {
			left := curLevel[i]
			if i+1 < n {
				next = append(next, h.Pair(left, curLevel[i+1]))
			} else {
				if dupLast {
					next = append(next, h.Pair(left, left))
				} else {
					next = append(next, left)
				}
			}
		}
		pos = pos / 2
		curLevel = next
	}
	root := curLevel[0]
	leafHash := h.Leaf(leaves[index])
	return leafHash, proof, root, nil
}

// Verify confere se a prova reconstrói a raiz esperada.
func Verify(leafHash []byte, proof []ProofItem, expectedRoot []byte, h Hasher) bool {
	cur := leafHash
	for _, it := range proof {
		switch it.Direction {
		case 'L':
			cur = h.Pair(it.Sibling, cur)
		case 'R':
			cur = h.Pair(cur, it.Sibling)
		default:
			return false
		}
	}
	if len(cur) != len(expectedRoot) {
		return false
	}
	for i := range cur {
		if cur[i] != expectedRoot[i] {
			return false
		}
	}
	return true
}

// BlockHeader mínimo para demo SPV.
type BlockHeader struct {
	MerkleRoot []byte
}

// LightClient guarda apenas o cabeçalho e verifica inclusão por prova.
type LightClient struct {
	Header BlockHeader
}

func (lc LightClient) VerifyTxInclusion(tx []byte, proof []ProofItem, h Hasher) bool {
	leaf := h.Leaf(tx)
	return Verify(leaf, proof, lc.Header.MerkleRoot, h)
}
