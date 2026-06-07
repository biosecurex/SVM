#include "seal/seal.h"
#include <iostream>
#include <vector>
#include <fstream>
#include <string>
#include <cmath>
#include <sstream>
#include <algorithm>

using namespace std;
using namespace seal;

vector<vector<double>> read_csv(string filename, int num_features) {
    vector<vector<double>> data;
    ifstream file(filename);
    if (!file.is_open()) {
        cout << "[HATA] Dosya acilamadi: " << filename << endl;
        return data;
    }

    bool is_weights_file = (filename.find("weights") != string::npos);
    string line;
    vector<double> all_numbers;

    while (getline(file, line)) {
        if (line.empty()) continue;
        char delimiter = (line.find(';') != string::npos) ? ';' : ',';
        stringstream ss(line);
        string val;
        vector<double> row;

        while (getline(ss, val, delimiter)) {
            try {
                if (!val.empty()) {
                    replace(val.begin(), val.end(), ',', '.');
                    val.erase(remove(val.begin(), val.end(), ' '), val.end());
                    double num = stod(val);
                    if (is_weights_file) all_numbers.push_back(num);
                    else row.push_back(num);
                }
            }
            catch (...) { continue; }
        }
        if (!is_weights_file && !row.empty()) {
            if (row.size() > (size_t)num_features) row.resize(num_features);
            data.push_back(row);
        }
    }
    if (is_weights_file && !all_numbers.empty()) {
        if (all_numbers.size() > (size_t)num_features) all_numbers.resize(num_features);
        data.push_back(all_numbers);
    }
    file.close();
    return data;
}

// ? DEÐÝÞÝKLÝK 1: context ve public_key artýk main'den parametre olarak geliyor
void encrypt_data_only(
    string input_csv,
    string weights_csv,
    string output_data_bin,
    string output_weights_bin,
    int num_features,
    shared_ptr<SEALContext> context,   // main'den geliyor
    PublicKey& public_key)             // main'den geliyor
{
    Encryptor encryptor(*context, public_key);
    CKKSEncoder encoder(*context);
    double scale = pow(2.0, 40.0);

    // A. AÐIRLIKLARI DÝKEY PAKETLE VE ÞÝFRELE
    vector<vector<double>> weights_raw = read_csv(weights_csv, num_features);
    if (weights_raw.empty()) {
        cout << "[HATA] Agirlik dosyasi okunamadi: " << weights_csv << endl;
        return;
    }

    // ? DEÐÝÞÝKLÝK 2: weights_raw[0].size() kontrolü eklendi
    if ((int)weights_raw[0].size() != num_features) {
        cout << "[HATA] Agirlik sayisi (" << weights_raw[0].size()
            << ") num_features (" << num_features << ") ile eslesmýyor!" << endl;
        return;
    }

    ofstream out_w(output_weights_bin, ios::binary);
    for (int f = 0; f < num_features; f++) {
        vector<double> weight_vector(encoder.slot_count(), weights_raw[0][f]);
        Plaintext p_w;
        encoder.encode(weight_vector, scale, p_w);
        Ciphertext c_w;
        encryptor.encrypt(p_w, c_w);
        c_w.save(out_w);
    }
    out_w.close();
    cout << "[OK] Agirliklar DIKEY duzende sifrelendi." << endl;

    // B. TEST VERÝLERÝNÝ DÝKEY PAKETLE VE ÞÝFRELE
    vector<vector<double>> test_data = read_csv(input_csv, num_features);
    if (test_data.empty()) {
        cout << "[HATA] Test verisi okunamadi: " << input_csv << endl;
        return;
    }

    // ? DEÐÝÞÝKLÝK 2: slot_count kontrolü — EKG için kritik (187 << 4096)
    size_t num_rows = test_data.size();
    if (num_rows > encoder.slot_count()) {
        cout << "[HATA] Ornek sayisi (" << num_rows
            << ") slot_count'u (" << encoder.slot_count() << ") asiyor!" << endl;
        return;
    }

    ofstream out_d(output_data_bin, ios::binary);
    out_d.write(reinterpret_cast<const char*>(&num_rows), sizeof(size_t));

    for (int f = 0; f < num_features; f++) {
        vector<double> feature_vector(encoder.slot_count(), 0.0);
        for (size_t r = 0; r < num_rows; r++) {
            feature_vector[r] = test_data[r][f];
        }
        Plaintext p_d;
        encoder.encode(feature_vector, scale, p_d);
        Ciphertext c_d;
        encryptor.encrypt(p_d, c_d);
        c_d.save(out_d);
    }
    out_d.close();
    cout << "[OK] Test verileri DIKEY duzende sifrelendi. Ornek: " << num_rows << endl;
}