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

double load_single_bias_value(string filename) {
    ifstream file(filename);
    string line;
    if (file.is_open() && getline(file, line)) {
        replace(line.begin(), line.end(), ',', '.');
        return stod(line);
    }
    return 0.0;
}

// ✅ DEĞİŞİKLİK 1: context ve relin_keys artık main'den parametre olarak geliyor
void run_svm_prediction_fully_homomorphic(
    string dataset_name,
    string input_data_bin,
    string input_weights_bin,
    string output_bin,
    string bias_csv,
    size_t num_features,
    shared_ptr<SEALContext> context,   // main'den geliyor
    RelinKeys& relin_keys)             // main'den geliyor
{
    cout << "\n--- " << dataset_name << " Tam Homomorfik Dikey Islem Basliyor ---" << endl;

    CKKSEncoder encoder(*context);
    Evaluator evaluator(*context);

    // ✅ DEĞİŞİKLİK 1: KeyGenerator ve relin_keys üretimi KALDIRILDI
    // Artık main'deki anahtarlarla tutarlı çalışıyor

    ifstream fs_x(input_data_bin, ios::binary);
    ifstream fs_w(input_weights_bin, ios::binary);
    if (!fs_x.is_open() || !fs_w.is_open()) {
        cout << "[HATA] Sifreli girdi dosyalari acilamadi!" << endl;
        return;
    }

    size_t num_samples;
    fs_x.read(reinterpret_cast<char*>(&num_samples), sizeof(size_t));

    double bias_val = load_single_bias_value(bias_csv);

    Ciphertext score_accumulator;
    bool first = true;

    for (size_t f = 0; f < num_features; f++) {
        Ciphertext x_feature;
        Ciphertext w_feature;
        x_feature.load(*context, fs_x);
        w_feature.load(*context, fs_w);

        Ciphertext multiplied;
        evaluator.multiply(x_feature, w_feature, multiplied);
        evaluator.relinearize_inplace(multiplied, relin_keys);
        evaluator.rescale_to_next_inplace(multiplied);

        if (first) {
            score_accumulator = multiplied;
            first = false;
        }
        else {
            // Toplama öncesi scale senkronizasyonu
            evaluator.mod_switch_to_inplace(score_accumulator, multiplied.parms_id());
            score_accumulator.scale() = multiplied.scale();
            evaluator.add_inplace(score_accumulator, multiplied);
        }
    }

    fs_x.close();
    fs_w.close();

    // ✅ DEĞİŞİKLİK 2: score_accumulator.scale() zorlaması KALDIRILDI
    Plaintext p_b;
    encoder.encode(bias_val, score_accumulator.scale(), p_b);
    evaluator.mod_switch_to_inplace(p_b, score_accumulator.parms_id());
    evaluator.add_plain_inplace(score_accumulator, p_b);

    ofstream out(output_bin, ios::binary);
    out.write(reinterpret_cast<const char*>(&num_samples), sizeof(size_t));
    score_accumulator.save(out);
    out.close();

    cout << "[TAMAM] " << dataset_name << " icin tum skorlar tek pakette uretildi." << endl;
}