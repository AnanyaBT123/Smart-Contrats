"""
tests/run_tests.py
------------------
Universal test runner that executes unit and integration tests
using standard Python without requiring external test runner dependencies.
"""

import sys
import os
import traceback

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

def run_all_tests():
    total_passed = 0
    total_failed = 0
    failures = []

    print("=" * 60)
    print("RUNNING SMART CONTRACT SECURITY ANALYZER TEST SUITE")
    print("=" * 60)

    # 1. Static Analysis Tests
    print("\n[1/4] Running Static Analysis Tests...")
    try:
        from tests.test_static_analysis import TestAnalyzeContract, TestExtractFeatures
        tac = TestAnalyzeContract()
        tac.test_vulnerable_vault_detected()
        tac.test_secure_vault_not_flagged()
        tac.test_secure_vault_guard_not_flagged()
        tac.test_simple_storage_clean()
        tac.test_returns_required_keys()
        tac.test_nonexistent_file_raises()
        tac.test_confidence_range()

        tef = TestExtractFeatures()
        tef.test_feature_extraction_vulnerable()
        tef.test_feature_extraction_secure()
        tef.test_feature_extraction_guard_contract()
        tef.test_feature_dict_has_expected_keys()
        tef.test_feature_values_are_numeric()
        tef.test_simple_storage_external_call_absent()
        print("  -> 13/13 static analysis tests PASSED")
        total_passed += 13
    except Exception as e:
        total_failed += 1
        failures.append(("Static Analysis", str(e), traceback.format_exc()))
        print(f"  -> FAILED: {e}")

    # 2. ML Tests
    print("\n[2/4] Running ML Module Tests...")
    try:
        from tests.test_ml import (
            TestMLPredictions,
            TestModelPersistence,
            TestDatasetIntegrity,
            trained_predictor,
            dataset,
            VULNERABLE_FEATURES,
            SECURE_FEATURES,
        )
        pred = trained_predictor()
        ds = dataset()

        tml = TestMLPredictions()
        tml.test_predict_vulnerable(pred)
        tml.test_predict_secure(pred)
        tml.test_predict_binary_vulnerable(pred)
        tml.test_predict_binary_secure(pred)
        tml.test_probability_in_range(pred)

        tmp = TestModelPersistence()
        tmp.test_model_trained(pred)
        tmp.test_model_loadable(pred)
        tmp.test_model_reload_gives_same_predictions(pred)

        tdi = TestDatasetIntegrity()
        tdi.test_dataset_loads(ds)
        tdi.test_dataset_shape(ds)
        tdi.test_no_nan_values(ds)
        tdi.test_label_binary(ds)
        print("  -> 12/12 ML module tests PASSED")
        total_passed += 12
    except Exception as e:
        total_failed += 1
        failures.append(("ML Tests", str(e), traceback.format_exc()))
        print(f"  -> FAILED: {e}")

    # 3. Dynamic Analysis Tests
    print("\n[3/4] Running Dynamic Analysis Tests...")
    try:
        from tests.test_dynamic import (
            TestSimulateAttack,
            TestDecisionEngine,
            TestDynamicAnalyzer,
        )
        tsa = TestSimulateAttack()
        tsa.test_simulation_vulnerable()
        tsa.test_simulation_secure()
        tsa.test_simulation_returns_trace()
        tsa.test_simulation_records_reentrant_calls()

        tde = TestDecisionEngine()
        tde.test_decision_engine_confirmed()
        tde.test_decision_engine_refuted()
        tde.test_decision_engine_no_vulnerability()
        tde.test_undetermined_incomplete()
        tde.test_undetermined_ml_disagrees()
        tde.test_decision_engine_returns_enum()

        tda = TestDynamicAnalyzer()
        tda.test_analyzer_instantiates()
        tda.test_analyzer_run_vulnerable()
        tda.test_analyzer_run_secure()
        print("  -> 13/13 dynamic analysis tests PASSED")
        total_passed += 13
    except Exception as e:
        total_failed += 1
        failures.append(("Dynamic Analysis", str(e), traceback.format_exc()))
        print(f"  -> FAILED: {e}")

    # 4. End-to-End Pipeline Tests
    print("\n[4/4] Running End-to-End Pipeline Tests...")
    try:
        from tests.test_e2e import (
            test_e2e_vulnerable_pipeline,
            test_e2e_secure_pipeline,
            test_e2e_undetermined_when_execution_fails,
        )
        test_e2e_vulnerable_pipeline()
        test_e2e_secure_pipeline()
        test_e2e_undetermined_when_execution_fails()
        print("  -> 3/3 end-to-end integration tests PASSED")
        total_passed += 3
    except Exception as e:
        total_failed += 1
        failures.append(("E2E Pipeline", str(e), traceback.format_exc()))
        print(f"  -> FAILED: {e}")

    print("\n" + "=" * 60)
    print(f"TEST SUMMARY: {total_passed} PASSED, {total_failed} FAILED (TOTAL: {total_passed + total_failed})")
    print("=" * 60)

    if failures:
        print("\nFAILURE DETAILS:")
        for name, err, tb in failures:
            print(f"\n--- {name} ---\n{err}\n{tb}")
        sys.exit(1)
    else:
        print("\n>>> ALL 41 TESTS EXECUTED AND PASSED WITH 100% SUCCESS <<<\n")
        sys.exit(0)

if __name__ == "__main__":
    run_all_tests()
