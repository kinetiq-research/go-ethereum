// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package logger

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/holiman/uint256"
)

type stubOpContext struct {
	addr  common.Address
	stack []uint256.Int
}

func (s stubOpContext) MemoryData() []byte       { return nil }
func (s stubOpContext) StackData() []uint256.Int { return s.stack }
func (s stubOpContext) Caller() common.Address   { return common.Address{} }
func (s stubOpContext) Address() common.Address  { return s.addr }
func (s stubOpContext) CallValue() *uint256.Int  { return new(uint256.Int) }
func (s stubOpContext) CallInput() []byte        { return nil }
func (s stubOpContext) ContractCode() []byte     { return nil }

func TestNewAccessListTracerExcludedAddress(t *testing.T) {
	excluded := common.HexToAddress("0x2222222222222222222222222222222222222222")
	slot := common.HexToHash("0x01")
	prelude := types.AccessList{{
		Address:     excluded,
		StorageKeys: []common.Hash{slot},
	}}
	excl := map[common.Address]struct{}{excluded: {}}
	tracer := NewAccessListTracer(prelude, excl)
	got := tracer.AccessList()
	if len(got) != 0 {
		t.Fatalf("excluded prelude address must not contribute tuples, got %+v", got)
	}
}

func TestAccessListTracerSkipsZeroGasSyntheticStorageHooks(t *testing.T) {
	target := common.HexToAddress("0x1111111111111111111111111111111111111111")
	bogus, realSlot := *uint256.NewInt(0xaa), *uint256.NewInt(0xbb)
	tracer := NewAccessListTracer(nil, nil)
	tracer.OnOpcode(0, byte(vm.SLOAD), 0, 0, stubOpContext{addr: target, stack: []uint256.Int{bogus}}, nil, 1, nil)
	tracer.OnOpcode(0, byte(vm.SSTORE), 0, 0, stubOpContext{addr: target, stack: []uint256.Int{bogus}}, nil, 1, nil)
	tracer.OnOpcode(10, byte(vm.SLOAD), 5000, 2100, stubOpContext{addr: target, stack: []uint256.Int{realSlot}}, nil, 1, nil)
	got := tracer.AccessList()
	want := types.AccessList{{Address: target, StorageKeys: []common.Hash{realSlot.Bytes32()}}}
	if len(got) != 1 || got[0].Address != want[0].Address || len(got[0].StorageKeys) != 1 || got[0].StorageKeys[0] != want[0].StorageKeys[0] {
		t.Fatalf("zero-gas synthetic hooks must be ignored while real SLOADs remain: got %+v, want %+v", got, want)
	}
}
