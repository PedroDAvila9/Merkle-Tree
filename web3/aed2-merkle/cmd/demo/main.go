
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"merkle-demo/merkle"
)

func toBytes(ss []string) [][]byte {
	bb := make([][]byte, len(ss))
	for i, s := range ss {
		bb[i] = []byte(s)
	}
	return bb
}

func main() {
	idx := flag.Int("index", 1, "índice da transação para gerar prova")
	bitcoin := flag.Bool("bitcoin", false, "usa double-SHA256 (estilo Bitcoin)")
	noDup := flag.Bool("no-dup", false, "não duplica última folha quando ímpar (didático)")
	flag.Parse()

	txs := []string{
		"Alice paga 5 para Bob",
		"Carol paga 2 para Dave",
		"Eve paga 10 para Frank",
		"Grace paga 1 para Heidi",
		"Ivan paga 3 para Judy",
	}

	var h merkle.Hasher = merkle.SHA256Hasher{}
	if *bitcoin {
		h = merkle.DoubleSHA256Hasher{}
	}

	dupLast := !*noDup
	root := merkle.Root(toBytes(txs), dupLast, h)
	fmt.Println("Merkle root:", hex.EncodeToString(root))

	leaf, proof, recomputed, err := merkle.Proof(toBytes(txs), *idx, dupLast, h)
	if err != nil {
		fmt.Println("erro:", err)
		return
	}
	fmt.Println("Leaf (tx", *idx, "):", hex.EncodeToString(leaf))
	fmt.Println("Root recomputada:", hex.EncodeToString(recomputed))
	fmt.Println("Tamanho da prova:", len(proof))
	for i, p := range proof {
		dir := string([]byte{p.Direction})
		fmt.Printf("  %d: dir=%s, sibling=%s\n", i, dir, hex.EncodeToString(p.Sibling))
	}

	// SPV demo
	header := merkle.BlockHeader{MerkleRoot: root}
	lc := merkle.LightClient{Header: header}
	ok := lc.VerifyTxInclusion([]byte(txs[*idx]), proof, h)
	fmt.Println("Prova válida?", ok)

	// Integridade: alterar 1 byte invalida
	txsAlt := make([]string, len(txs))
	copy(txsAlt, txs)
	txsAlt[*idx] = txs[*idx] + " (alterado)"
	leafBad := h.Leaf([]byte(txsAlt[*idx]))
	ok2 := merkle.Verify(leafBad, proof, root, h)
	fmt.Println("Prova com tx alterada válida?", ok2)
}
