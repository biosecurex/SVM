#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cmath>
#include <memory>
#include <algorithm>
#include "seal/seal.h"

using namespace std;
using namespace seal;

vector<double> read_ground_truth(string filename) {
    vector<double> y;
    ifstream file(filename);
    if (!file.is_open()) return y;
    string line;
    while (getline(file, line)) {
        if (!line.empty()) {
            try {
                replace(line.begin(), line.end(), ',', '.');
                line.erase(remove(line.begin(), line.end(), ' '), line.end());
                y.push_back(stod(line));
            }
            catch (...) { continue; }
        }
    }
    return y;
}

shared_ptr<SEALContext> create_decrypt_ckks_context() {
    EncryptionParameters parms(scheme_type::ckks);
    size_t poly_modulus_degree = 8192;
    parms.set_poly_modulus_degree(poly_modulus_degree);
    parms.set_coeff_modulus(CoeffModulus::Create(poly_modulus_degree, { 60, 40, 40, 60 }));
    return make_shared<SEALContext>(parms);
}

void evaluate_svm_ckks(string name, string res_bin, string y_csv, string sk_key) {
    cout << "\n--- " << name << " SONUCLARI COZULUYOR ---" << endl;

    auto context = create_decrypt_ckks_context();

    SecretKey secret_key;
    ifstream sk_file(sk_key, ios::binary);
    if (!sk_file.is_open()) return;
    secret_key.load(*context, sk_file);

    Decryptor decryptor(*context, secret_key);
    CKKSEncoder encoder(*context);

    vector<double> y_test = read_ground_truth(y_csv);
    ifstream fs(res_bin, ios::binary);
    if (!fs.is_open() || y_test.empty()) return;

    size_t num_samples;
    fs.read(reinterpret_cast<char*>(&num_samples), sizeof(size_t));

    size_t limit = min(num_samples, y_test.size());
    int correct = 0;

    // TEK BİR CIPHERTEXT OKUYORUZ (TÜM HASTALAR İÇERİDE)
    Ciphertext encrypted_res;
    if (encrypted_res.load(*context, fs)) {
        Plaintext plain_res;
        decryptor.decrypt(encrypted_res, plain_res);

        vector<double> final_scores;
        encoder.decode(plain_res, final_scores);

        // Vektördeki her bir indeksi ilgili hastayla eşleştiriyoruz
        for (size_t i = 0; i < limit; i++) {
            double score = final_scores[i];
            int prediction = (score > 0.0) ? 1 : 0;

            if (prediction == (int)y_test[i]) {
                correct++;
            }
        }
    }
    fs.close();

    double accuracy = (limit > 0) ? ((double)correct / (double)limit * 100.0) : 0.0;

    cout << "--------------------------------------" << endl;
    cout << "[SVM] Islenen Ornek Sayisi: " << limit << endl;
    cout << "[SVM] Dogru Tahmin: " << correct << endl;
    cout << "[SVM] Accuracy: %" << accuracy << endl;
    cout << "--------------------------------------" << endl;
}