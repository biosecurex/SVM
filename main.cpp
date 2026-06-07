#include "seal/seal.h"
#include <iostream>
#include <vector>
#include <string>
#include <fstream>

using namespace std;
using namespace seal;

// 1. Þifreleme Modülü (encrypt_all.cpp)
extern void encrypt_data_only(
    string input_csv,
    string weights_csv,
    string output_data_bin,
    string output_weights_bin,
    int num_features,
    shared_ptr<SEALContext> context,
    PublicKey& public_key);

// 2. Tam Homomorfik Hesaplama Modülü (homomorphic_ml.cpp)
extern void run_svm_prediction_fully_homomorphic(
    string dataset_name,
    string input_data_bin,
    string input_weights_bin,
    string output_bin,
    string bias_csv,
    size_t num_features,
    shared_ptr<SEALContext> context,
    RelinKeys& relin_keys);

// 3. Deþifre ve Analiz Modülü (decrypt_all.cpp)
extern void evaluate_svm_ckks(
    string name,
    string res_bin,
    string y_csv,
    string sk_key);


int main() {
    try {
        cout << "=== BIOSECUREX: PRIVACY-PRESERVING ML SYSTEM ===" << endl;

        // Tek seferlik SEAL context ve anahtar üretimi
        EncryptionParameters parms(scheme_type::ckks);
        size_t poly_modulus_degree = 8192;
        parms.set_poly_modulus_degree(poly_modulus_degree);
        parms.set_coeff_modulus(CoeffModulus::Create(poly_modulus_degree, { 60, 40, 40, 60 }));

        auto context = make_shared<SEALContext>(parms);

        KeyGenerator keygen(*context);
        SecretKey secret_key = keygen.secret_key();

        PublicKey public_key;
        keygen.create_public_key(public_key);

        RelinKeys relin_keys;
        keygen.create_relin_keys(relin_keys);

        // Secret key'i decrypt için diske kaydet
        ofstream sk_file("secret.key", ios::binary);
        secret_key.save(sk_file);
        sk_file.close();

        cout << "[OK] Anahtarlar olusturuldu." << endl;

        string hd_path = R"(C:\Users\Zeliha\source\repos\biosecurex\x64\Release\)";

        // --- DATASET 1: HEART DISEASE ---
        cout << "\n>>> [1/3] HEART DISEASE ISLEMLERI" << endl;

        encrypt_data_only(
            hd_path + "heart_disease_x_test.csv",
            hd_path + "heart_disease_svm_weights.csv",
            "heart_disease_x_test.bin",
            "heart_disease_weights.bin",
            13, context, public_key);

        run_svm_prediction_fully_homomorphic(
            "Heart Disease",
            "heart_disease_x_test.bin",
            "heart_disease_weights.bin",
            "heart_disease_svm_scores.bin",
            hd_path + "heart_disease_svm_bias.csv",
            13, context, relin_keys);

        evaluate_svm_ckks(
            "Heart Disease",
            "heart_disease_svm_scores.bin",
            hd_path + "heart_disease_y_test.csv",
            "secret.key");

        // --- DATASET 2: ECG HEARTBEAT ---
        cout << "\n>>> [2/3] ECG HEARTBEAT ISLEMLERI" << endl;

        encrypt_data_only(
            hd_path + "ekg_heartbeat_x_test.csv",
            hd_path + "ekg_heartbeat_svm_weights.csv",
            "ekg_heartbeat_x_test.bin",
            "ekg_heartbeat_weights.bin",
            187, context, public_key);

        run_svm_prediction_fully_homomorphic(
            "ECG Heartbeat",
            "ekg_heartbeat_x_test.bin",
            "ekg_heartbeat_weights.bin",
            "ekg_heartbeat_svm_scores.bin",
            hd_path + "ekg_heartbeat_svm_bias.csv",
            187, context, relin_keys);

        evaluate_svm_ckks(
            "ECG Heartbeat",
            "ekg_heartbeat_svm_scores.bin",
            hd_path + "ekg_heartbeat_y_test.csv",
            "secret.key");

        // --- DATASET 3: DIABETES ---
        cout << "\n>>> [3/3] DIABETES ISLEMLERI" << endl;

        encrypt_data_only(
            hd_path + "cdc_diabetes_x_test.csv",
            hd_path + "cdc_diabetes_svm_weights.csv",
            "cdc_diabetes_x_test.bin",
            "cdc_diabetes_weights.bin",
            21, context, public_key);

        run_svm_prediction_fully_homomorphic(
            "Diabetes",
            "cdc_diabetes_x_test.bin",
            "cdc_diabetes_weights.bin",
            "cdc_diabetes_svm_scores.bin",
            hd_path + "cdc_diabetes_svm_bias.csv",
            21, context, relin_keys);

        evaluate_svm_ckks(
            "Diabetes",
            "cdc_diabetes_svm_scores.bin",
            hd_path + "cdc_diabetes_y_test.csv",
            "secret.key");

        cout << "\n=== TUM VERI SETLERI BASARIYLA ISLENDI ===" << endl;
    }
    catch (const exception& e) {
        cerr << "\n[KRITIK HATA]: " << e.what() << endl;
    }

    cout << "\nCikmak icin bir tusa basip Enter'a basin...";
    string wait;
    cin >> wait;

    return 0;
}