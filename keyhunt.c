#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/sha.h>
#include <openssl/ripemd.h>
#include <openssl/obj_mac.h>
#include <openssl/evp.h>
#include <signal.h>
#include <unistd.h>

// Global variables
volatile int found = 0;
volatile unsigned long long total_keys = 0;
pthread_mutex_t lock;
char target_hash160[41];
BIGNUM *range_start;
BIGNUM *range_end;
BIGNUM *range_per_thread;
int num_threads;
time_t start_time;

// Structure to pass data to threads
typedef struct {
    int thread_id;
    BIGNUM *start;
    BIGNUM *end;
} ThreadData;

// Convert binary to hex string
void bin_to_hex(const unsigned char *bin, int len, char *hex) {
    for (int i = 0; i < len; i++) {
        sprintf(hex + (i * 2), "%02x", bin[i]);
    }
    hex[len * 2] = '\0';
}

// Compute HASH160 (RIPEMD160(SHA256(pubkey)))
void compute_hash160(const unsigned char *pubkey, int pubkey_len, unsigned char *hash160) {
    unsigned char sha256_hash[SHA256_DIGEST_LENGTH];
    
    // SHA256
    SHA256(pubkey, pubkey_len, sha256_hash);
    
    // RIPEMD160
    RIPEMD160(sha256_hash, SHA256_DIGEST_LENGTH, hash160);
}

// Convert Hash160 to Bitcoin address (Base58Check)
void hash160_to_address(const unsigned char *hash160, char *address) {
    unsigned char versioned[21];
    unsigned char checksum_full[SHA256_DIGEST_LENGTH];
    unsigned char checksum_hash[SHA256_DIGEST_LENGTH];
    unsigned char binary[25];
    
    // Add version byte (0x00 for mainnet)
    versioned[0] = 0x00;
    memcpy(versioned + 1, hash160, 20);
    
    // Double SHA256 for checksum
    SHA256(versioned, 21, checksum_full);
    SHA256(checksum_full, SHA256_DIGEST_LENGTH, checksum_hash);
    
    // Combine versioned hash and checksum
    memcpy(binary, versioned, 21);
    memcpy(binary + 21, checksum_hash, 4);
    
    // Base58 encoding
    const char *base58_chars = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    char temp[50];
    int temp_len = 0;
    
    BIGNUM *bn = BN_new();
    BIGNUM *bn58 = BN_new();
    BIGNUM *bn0 = BN_new();
    BIGNUM *dv = BN_new();
    BIGNUM *rem = BN_new();
    BN_CTX *ctx = BN_CTX_new();
    
    BN_bin2bn(binary, 25, bn);
    BN_set_word(bn58, 58);
    BN_zero(bn0);
    
    while (BN_cmp(bn, bn0) > 0) {
        BN_div(dv, rem, bn, bn58, ctx);
        temp[temp_len++] = base58_chars[BN_get_word(rem)];
        BN_copy(bn, dv);
    }
    
    // Add leading '1's for leading zero bytes
    for (int i = 0; i < 25 && binary[i] == 0; i++) {
        temp[temp_len++] = '1';
    }
    
    // Reverse the string
    for (int i = 0; i < temp_len; i++) {
        address[i] = temp[temp_len - 1 - i];
    }
    address[temp_len] = '\0';
    
    BN_free(bn);
    BN_free(bn58);
    BN_free(bn0);
    BN_free(dv);
    BN_free(rem);
    BN_CTX_free(ctx);
}

// Generate public key from private key
int get_public_key(const BIGNUM *private_key, unsigned char *pubkey_compressed, int *pubkey_len) {
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_secp256k1);
    if (!key) return 0;
    
    const EC_GROUP *group = EC_KEY_get0_group(key);
    EC_POINT *pub = EC_POINT_new(group);
    BN_CTX *ctx = BN_CTX_new();
    
    // Generate public key point
    if (!EC_POINT_mul(group, pub, private_key, NULL, NULL, ctx)) {
        EC_POINT_free(pub);
        EC_KEY_free(key);
        BN_CTX_free(ctx);
        return 0;
    }
    
    // Get compressed public key
    EC_KEY_set_public_key(key, pub);
    EC_KEY_set_conv_form(key, POINT_CONVERSION_COMPRESSED);
    
    *pubkey_len = i2o_ECPublicKey(key, NULL);
    unsigned char *pubkey_ptr = pubkey_compressed;
    i2o_ECPublicKey(key, &pubkey_ptr);
    
    EC_POINT_free(pub);
    EC_KEY_free(key);
    BN_CTX_free(ctx);
    
    return 1;
}

// Worker thread function
void *search_thread(void *arg) {
    ThreadData *data = (ThreadData *)arg;
    
    BIGNUM *current = BN_dup(data->start);
    BIGNUM *one = BN_new();
    BN_one(one);
    BN_CTX *ctx = BN_CTX_new();
    
    unsigned char pubkey[65];
    int pubkey_len;
    unsigned char hash160[20];
    char hash160_hex[41];
    char privkey_hex[65];
    char address[50];
    
    unsigned long long local_count = 0;
    
    // Pre-compute EC group for faster operations
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_secp256k1);
    const EC_GROUP *group = EC_KEY_get0_group(key);
    EC_POINT *pub = EC_POINT_new(group);
    EC_POINT *generator = EC_POINT_dup(EC_GROUP_get0_generator(group), group);
    
    while (BN_cmp(current, data->end) <= 0 && !found) {
        // Generate public key
        if (EC_POINT_mul(group, pub, current, NULL, NULL, ctx)) {
            // Get compressed public key
            EC_KEY_set_public_key(key, pub);
            EC_KEY_set_conv_form(key, POINT_CONVERSION_COMPRESSED);
            
            pubkey_len = i2o_ECPublicKey(key, NULL);
            unsigned char *pubkey_ptr = pubkey;
            i2o_ECPublicKey(key, &pubkey_ptr);
            
            // Compute hash160
            compute_hash160(pubkey, pubkey_len, hash160);
            bin_to_hex(hash160, 20, hash160_hex);
            
            // Check if matches target
            if (strcasecmp(hash160_hex, target_hash160) == 0) {
                found = 1;
                
                // Get private key hex
                char *pk_hex = BN_bn2hex(current);
                hash160_to_address(hash160, address);
                
                printf("\n");
                printf("==================== FOUND ====================\n");
                printf("Private Key: %s\n", pk_hex);
                printf("Hash160:     %s\n", hash160_hex);
                printf("Address:     %s\n", address);
                printf("Thread:      %d\n", data->thread_id);
                printf("===============================================\n");
                
                // Save to file
                FILE *f = fopen("found_keys.txt", "a");
                if (f) {
                    fprintf(f, "Private Key: %s\n", pk_hex);
                    fprintf(f, "Hash160: %s\n", hash160_hex);
                    fprintf(f, "Address: %s\n", address);
                    fprintf(f, "---\n");
                    fclose(f);
                }
                
                OPENSSL_free(pk_hex);
                break;
            }
        }
        
        BN_add(current, current, one);
        local_count++;
        
        // Update global counter periodically
        if (local_count % 1000 == 0) {
            pthread_mutex_lock(&lock);
            total_keys += 1000;
            pthread_mutex_unlock(&lock);
        }
    }
    
    // Add remaining count
    pthread_mutex_lock(&lock);
    total_keys += local_count % 1000;
    pthread_mutex_unlock(&lock);
    
    EC_POINT_free(pub);
    EC_POINT_free(generator);
    EC_KEY_free(key);
    BN_free(current);
    BN_free(one);
    BN_CTX_free(ctx);
    
    return NULL;
}

// Status display thread
void *status_thread(void *arg) {
    while (!found) {
        sleep(5);
        
        pthread_mutex_lock(&lock);
        unsigned long long keys = total_keys;
        pthread_mutex_unlock(&lock);
        
        time_t now = time(NULL);
        double elapsed = difftime(now, start_time);
        double speed = (elapsed > 0) ? keys / elapsed : 0;
        
        printf("\r[Status] Keys: %llu | Speed: %.2f keys/sec | Time: %.0fs    ", 
               keys, speed, elapsed);
        fflush(stdout);
    }
    return NULL;
}

// Convert Bitcoin address to Hash160
int address_to_hash160(const char *address, char *hash160_hex) {
    const char *base58_chars = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    
    BIGNUM *bn = BN_new();
    BIGNUM *bn58 = BN_new();
    BIGNUM *temp = BN_new();
    BN_CTX *ctx = BN_CTX_new();
    
    BN_zero(bn);
    BN_set_word(bn58, 58);
    
    for (int i = 0; address[i]; i++) {
        char *pos = strchr(base58_chars, address[i]);
        if (!pos) {
            BN_free(bn);
            BN_free(bn58);
            BN_free(temp);
            BN_CTX_free(ctx);
            return 0;
        }
        
        BN_mul(temp, bn, bn58, ctx);
        BN_add_word(temp, pos - base58_chars);
        BN_copy(bn, temp);
    }
    
    unsigned char binary[25];
    memset(binary, 0, 25);
    
    int len = BN_num_bytes(bn);
    if (len > 25) len = 25;
    
    BN_bn2bin(bn, binary + (25 - len));
    
    // Count leading '1's in address (they represent leading zero bytes)
    int leading_zeros = 0;
    for (int i = 0; address[i] == '1'; i++) {
        leading_zeros++;
    }
    
    // Extract hash160 (skip version byte, take next 20 bytes)
    bin_to_hex(binary + 1, 20, hash160_hex);
    
    BN_free(bn);
    BN_free(bn58);
    BN_free(temp);
    BN_CTX_free(ctx);
    
    return 1;
}

void print_banner() {
    printf("\n");
    printf("╔════════════════════════════════════════════╗\n");
    printf("║     Bitcoin Key Hunter for Termux         ║\n");
    printf("║           Fast Multi-threaded             ║\n");
    printf("╚════════════════════════════════════════════╝\n");
    printf("\n");
}

int main(int argc, char *argv[]) {
    print_banner();
    
    char start_hex[65], end_hex[65], target_input[100];
    
    // Get input from user
    printf("Enter range START (hex): ");
    scanf("%64s", start_hex);
    
    printf("Enter range END (hex): ");
    scanf("%64s", end_hex);
    
    printf("Enter target (address or hash160): ");
    scanf("%99s", target_input);
    
    printf("Enter number of threads: ");
    scanf("%d", &num_threads);
    
    if (num_threads < 1) num_threads = 1;
    if (num_threads > 16) num_threads = 16;
    
    // Parse target - check if it's an address or hash160
    if (target_input[0] == '1' || target_input[0] == '3') {
        // It's an address, convert to hash160
        if (!address_to_hash160(target_input, target_hash160)) {
            printf("Error: Invalid Bitcoin address\n");
            return 1;
        }
        printf("\nConverted address to Hash160: %s\n", target_hash160);
    } else {
        // Assume it's already hash160
        strncpy(target_hash160, target_input, 40);
        target_hash160[40] = '\0';
    }
    
    // Initialize OpenSSL
    range_start = BN_new();
    range_end = BN_new();
    range_per_thread = BN_new();
    
    // Parse hex ranges
    if (!BN_hex2bn(&range_start, start_hex)) {
        printf("Error: Invalid start range\n");
        return 1;
    }
    
    if (!BN_hex2bn(&range_end, end_hex)) {
        printf("Error: Invalid end range\n");
        return 1;
    }
    
    // Calculate range per thread
    BIGNUM *total_range = BN_new();
    BN_CTX *ctx = BN_CTX_new();
    
    BN_sub(total_range, range_end, range_start);
    
    BIGNUM *bn_threads = BN_new();
    BN_set_word(bn_threads, num_threads);
    BN_div(range_per_thread, NULL, total_range, bn_threads, ctx);
    
    // Print info
    char *start_str = BN_bn2hex(range_start);
    char *end_str = BN_bn2hex(range_end);
    char *range_str = BN_bn2hex(total_range);
    
    printf("\n");
    printf("Search Configuration:\n");
    printf("  Start:    %s\n", start_str);
    printf("  End:      %s\n", end_str);
    printf("  Target:   %s\n", target_hash160);
    printf("  Threads:  %d\n", num_threads);
    printf("\n");
    printf("Starting search...\n\n");
    
    OPENSSL_free(start_str);
    OPENSSL_free(end_str);
    OPENSSL_free(range_str);
    
    // Initialize mutex and threads
    pthread_mutex_init(&lock, NULL);
    
    pthread_t *threads = malloc(sizeof(pthread_t) * num_threads);
    ThreadData *thread_data = malloc(sizeof(ThreadData) * num_threads);
    
    start_time = time(NULL);
    
    // Create worker threads
    BIGNUM *thread_start = BN_dup(range_start);
    BIGNUM *one = BN_new();
    BN_one(one);
    
    for (int i = 0; i < num_threads; i++) {
        thread_data[i].thread_id = i;
        thread_data[i].start = BN_dup(thread_start);
        
        if (i == num_threads - 1) {
            thread_data[i].end = BN_dup(range_end);
        } else {
            thread_data[i].end = BN_new();
            BN_add(thread_data[i].end, thread_start, range_per_thread);
        }
        
        BN_add(thread_start, thread_data[i].end, one);
        
        pthread_create(&threads[i], NULL, search_thread, &thread_data[i]);
    }
    
    // Create status thread
    pthread_t status_tid;
    pthread_create(&status_tid, NULL, status_thread, NULL);
    
    // Wait for all threads
    for (int i = 0; i < num_threads; i++) {
        pthread_join(threads[i], NULL);
    }
    
    // Cancel status thread
    pthread_cancel(status_tid);
    
    if (!found) {
        printf("\n\nSearch completed. Key not found in range.\n");
    }
    
    // Cleanup
    for (int i = 0; i < num_threads; i++) {
        BN_free(thread_data[i].start);
        BN_free(thread_data[i].end);
    }
    
    free(threads);
    free(thread_data);
    
    BN_free(range_start);
    BN_free(range_end);
    BN_free(range_per_thread);
    BN_free(total_range);
    BN_free(bn_threads);
    BN_free(thread_start);
    BN_free(one);
    BN_CTX_free(ctx);
    
    pthread_mutex_destroy(&lock);
    
    return 0;
}
