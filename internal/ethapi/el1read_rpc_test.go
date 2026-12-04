package ethapi

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
)

type slowTxFilterer struct {
	passes atomic.Int64
	delay  time.Duration
}

func (f *slowTxFilterer) Setup(*state.StateDB) {
	f.passes.Add(1)
	time.Sleep(f.delay)
}

func (f *slowTxFilterer) TouchAddresses(*state.StateDB, *types.Transaction, common.Address) {}
func (f *slowTxFilterer) CheckFiltered(*state.StateDB, *types.Transaction, *types.Header) error {
	return nil
}

type timeoutBackend struct {
	Backend
	evmTimeout time.Duration
	filter     core.TxFilterer
}

func (b *timeoutBackend) RPCEVMTimeout() time.Duration { return b.evmTimeout }
func (b *timeoutBackend) TxFilter() core.TxFilterer    { return b.filter }

func TestDoEstimateGasStopsImmediatelyOnRPCEVMTimeout(t *testing.T) {
	from := common.HexToAddress("0x71562b71999873db5b286df957af199ec94617f7")
	to := common.HexToAddress("0x1234567890123456789012345678901234567890")
	// Contract: PUSH3 100000, GAS, GT (gas > 100000 ? STOP : REVERT)
	// Succeeds at 500k with ~21k used gas, fails at optimistic ~24k, and forces ~10 binary-search passes
	// unless gasestimator.Estimate honors call.RPCContext's RPCEVMTimeout.
	code := common.Hex2Bytes("620186a05a11600d57600080fd5b00")
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1e18)},
			to:   {Code: code},
		},
	}
	base := newTestBackend(t, 1, genesis, ethash.NewFaker(), nil)

	// Live parent context: only backend.RPCEVMTimeout() expires call.RPCContext.
	filter := &slowTxFilterer{delay: 25 * time.Millisecond}
	b := &timeoutBackend{Backend: base, evmTimeout: 35 * time.Millisecond, filter: filter}
	gas := hexutil.Uint64(500_000)
	args := TransactionArgs{From: &from, To: &to, Gas: &gas}
	_, err := DoEstimateGas(context.Background(), b, args, rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber), nil, nil, 500_000)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if passes := filter.passes.Load(); passes > 3 {
		t.Fatalf("expected gasestimator to stop after RPCEVMTimeout (<= 3 passes), ran %d passes", passes)
	}
}

func TestAccessListCapsPassesAt32(t *testing.T) {
	from := common.HexToAddress("0x71562b71999873db5b286df957af199ec94617f7")
	to := common.HexToAddress("0x1234567890123456789012345678901234567890")
	genesis := &core.Genesis{
		Config: params.TestChainConfig,
		Alloc: types.GenesisAlloc{
			from: {Balance: big.NewInt(1e18)},
			to:   {Code: common.Hex2Bytes("00")},
		},
	}
	backend := newTestBackend(t, 1, genesis, ethash.NewFaker(), nil)

	prevHook := vm.ArbitrumAccessListHook
	t.Cleanup(func() { vm.ArbitrumAccessListHook = prevHook })

	var passes atomic.Int64
	vm.ArbitrumAccessListHook = func(ctx context.Context, _ map[common.Address]struct{}) (context.Context, func() (types.AccessList, error)) {
		return ctx, func() (types.AccessList, error) {
			n := passes.Add(1)
			return types.AccessList{{
				Address:     common.HexToAddress("0x0000000000000000000000000000000000000806"),
				StorageKeys: []common.Hash{common.BigToHash(big.NewInt(n))},
			}}, nil
		}
	}

	gas := hexutil.Uint64(100_000)
	args := TransactionArgs{From: &from, To: &to, Gas: &gas}
	_, _, _, err := AccessList(context.Background(), backend, rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber), args, nil)
	if err == nil || !strings.Contains(err.Error(), "32 passes") {
		t.Fatalf("expected 32-pass cap error, got %v", err)
	}
	if got := passes.Load(); got != 32 {
		t.Fatalf("expected exactly 32 passes, got %d", got)
	}
}
