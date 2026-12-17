# Interview Walkthrough

Dokumen ini merupakan panduan penjelasan teknis dalam bahasa Indonesia. Istilah teknis dipertahankan dalam English agar sesuai dengan kode. Penjelasan harus disertai pembacaan source dan hasil eksekusi yang benar-benar tersedia.

**Status pemahaman manusia: NOT VERIFIED.** Dokumen dan automated demo tidak membuktikan bahwa kandidat dapat menjelaskan atau mengubah sistem secara mandiri. Status tersebut memerlukan sesi langsung dengan kandidat. Latihan perubahan requirement di bagian akhir belum diimplementasikan karena feature freeze.

## Ruang lingkup penjelasan

BriefFlow mengelola content brief dari draft hingga selesai atau dibatalkan. Requester memiliki request, coordinator menentukan designer, dan designer yang sedang ditugaskan mengerjakan request tersebut. Setiap delivery menghasilkan design version baru yang immutable. Requester dapat meminta revision atau menyetujui hasil terbaru.

Pisahkan tiga jenis bukti saat presentasi:

- Source menjelaskan perilaku yang diimplementasikan.
- Laporan test atau demo menjelaskan eksekusi tertentu pada revision dan environment tertentu.
- Kemampuan kandidat menjelaskan keputusan dan mengerjakan perubahan harus diamati secara langsung.

Diagram proses dan transaction tersedia pada [architecture](architecture.md). Langkah eksekusi tersedia pada [demo guide](demo-guide.md).

## Alur HTTP sampai commit

Gunakan `POST /v1/requests/{id}/submit` sebagai contoh. Semua path berikut relatif terhadap repository root; nomor baris merupakan titik navigasi pada source saat dokumen disusun.

| Tahap | Path dan symbol | Penjelasan yang perlu diberikan |
| --- | --- | --- |
| Composition | `src/briefflow/app.py:166–217`, `create_app` | Membuat Engine, session factory, `TokenVerifier`, `Lifecycle`, `RequestQueries`, dan `DeliveryAdmin`; menutup resource melalui lifespan |
| HTTP envelope | `src/briefflow/app.py:48–150`, `RequestEnvelopeMiddleware` | Membatasi body aktual hingga 65,536 bytes, memeriksa media type, menetapkan request ID, dan mengembalikan error tersanitasi |
| Route | `src/briefflow/requests/transport.py:413–445`, `build_router` dan nested `mutation`; `submit` pada `472–473` | Memverifikasi identity, memvalidasi target/query/header, lalu memanggil `parse_json` dan `Lifecycle.execute` |
| Authentication | `src/briefflow/requests/transport.py:223–230`, `verify_identity`; `src/briefflow/identity/__init__.py:143–186`, `TokenVerifier.verify` | Memeriksa satu Bearer header dan JWT; hasilnya hanya `VerifiedIdentity(issuer, subject)` |
| Command normalization | `src/briefflow/requests/brief.py:246–256`, `normalize_body` | Menolak unknown fields dan tipe yang salah; menormalisasi body sebelum transaction dibuka |
| Transaction ownership | `src/briefflow/requests/lifecycle.py:80–325`, `Lifecycle.execute` | Membuat Session lokal dengan `with self._sessions() as session, session.begin()` |
| Current account | `src/briefflow/requests/access.py:23–54`, `resolve_actor` | Memetakan issuer/subject ke account, mengambil shared advisory locks terurut, lalu memeriksa ulang active status |
| Resource access | `src/briefflow/requests/access.py:57–91`, `visibility_filter` dan `load_request` | Memfilter owner/assignee di SQL sebelum `FOR UPDATE`; request yang tidak terlihat menghasilkan 404 |
| Idempotency dan version | `Lifecycle.execute` | Memeriksa role, melakukan insert reservation dengan unique scope, mengembalikan cached result bila cocok, atau memeriksa aggregate version untuk command baru |
| Submit validation | `src/briefflow/requests/brief.py:304–320`, `validate_submit` | Memeriksa kelengkapan brief, deadline setelah database clock pascalock, dan deadline tidak melewati publication time |
| Persist | `Lifecycle.execute`; `src/briefflow/requests/lifecycle.py:327–374`, `Lifecycle._emit` | Update request, append audit, tulis exact event bytes dan pending delivery, lalu simpan status/body/header response |
| Commit dan response | Akhir context `session.begin()`; `requests/transport.py`, `_response` | Context manager melakukan commit sebelum caller menerima `MutationResult`; response menggunakan bytes yang telah disimpan |

Urutan tersebut perlu dijelaskan dengan tepat. Middleware mengumpulkan body sebelum route berjalan, tetapi JWT diverifikasi di route sebelum parsing command headers dan JSON. Discovery/JWKS refresh berlangsung sebelum business transaction, sehingga tidak menahan request lock selama network call. HTTP delivery juga tidak berlangsung di dalam transaction ini.

Jika exception muncul sebelum commit, seluruh perubahan termasuk idempotency reservation dibatalkan. Jika commit berhasil tetapi response hilang di jaringan, client dapat mengirim ulang command dengan key dan input semula.

## Sync execution dan Session ownership

Route menggunakan `def`, bukan `async def`, karena operasi SQLAlchemy/psycopg dan HTTPX bersifat blocking. FastAPI menjalankannya melalui thread pool. Async middleware hanya menangani pengumpulan body dan HTTP envelope; lifespan memindahkan cleanup/warmup blocking melalui `run_in_threadpool`.

`src/briefflow/db.py` membuat Engine bersama dan session factory dengan `autobegin=False` serta `expire_on_commit=False`. Setiap operasi membuat, membuka transaction, dan menutup Session sendiri. Session tidak boleh disimpan sebagai global object atau dibagikan kepada dua thread. Menambahkan `async` pada route tanpa mengganti adapter blocking tidak membuat database I/O menjadi nonblocking.

Batas resource saat ini harus dibedakan: Uvicorn membatasi concurrency menjadi 40 per process, sedangkan pool API hanya 5 connection tanpa overflow; worker dan receiver masing-masing 2. Pool timeout adalah 1 detik, lock timeout 500 ms, dan statement timeout 2 detik. Nilai ini membatasi resource dan waktu tunggu; nilai tersebut bukan hasil pengukuran throughput.

## JWT, application role, dan database role

JWT membuktikan identity dari issuer yang dikonfigurasi. `TokenVerifier.verify` memeriksa RS256, canonical issuer, audience, expiry, subject, `typ=Bearer`, dan allowed client melalui `azp`. Token tidak dapat memilih JWKS URL melalui `jku` atau `x5u`. Cache menggunakan TTL dan serialized refresh; expired keys tidak menjadi fallback saat refresh gagal.

Application role (`requester`, `designer`, `coordinator`) dan active status dibaca dari tabel `accounts` pada setiap operasi. JWT role claims tidak menjadi sumber izin workflow. Karena itu, token yang masih valid tidak cukup jika account dinonaktifkan atau designer sudah kehilangan assignment.

Database role (`briefflow_api`, `briefflow_worker`, `briefflow_receiver`) membatasi tindakan process terhadap tabel/schema. Role tersebut berbeda dari application role. Coordinator tetap menggunakan database credential API dan tidak memperoleh hak DDL. Receiver tidak memiliki akses business schema; worker tidak dapat mengubah immutable event bytes.

Contoh penolakan yang harus dapat dijelaskan:

- Designer lama mendapatkan `404 not_found` setelah reassignment, termasuk ketika mencoba cached retry.
- Coordinator dapat melihat request, tetapi `approve` tetap `403 forbidden`; approval merupakan command requester.
- JWT valid untuk account yang tidak dipetakan atau inactive menghasilkan `403 account_unavailable`.
- Token invalid menghasilkan `401 unauthenticated`; dependency OIDC yang tidak tersedia saat refresh diperlukan dapat menghasilkan `503 temporarily_unavailable`.

## Version dan idempotency

`If-Match` melindungi aggregate dari stale update. `Idempotency-Key` melindungi client retry dari pengulangan command yang sudah diterima. Keduanya memiliki fungsi dan hasil yang berbeda.

| Kasus | Hasil yang diharapkan |
| --- | --- |
| Key, normalized body, dan expected version sama; actor masih berwenang | Cached success dengan status, body bytes, ETag, dan Location semula jika ada |
| Key sama dalam scope actor/command/target, body atau expected version berbeda | `409 idempotency_conflict` |
| Key baru dengan version lama | `412 version_conflict` |
| Dua command berbeda memakai key baru dan version sama | Row lock menserialisasi eksekusi; satu diterima, yang lain mendapat 412 selama tetap berwenang |
| Existing-resource mutation tanpa `If-Match` | `428 precondition_required` |
| Same-key retry setelah actor kehilangan visibility | 404 sebelum cached result dibaca |

Fingerprint mencakup command, target scope, normalized body, dan expected version. Mengganti `If-Match` pada retry dengan key lama dapat menghasilkan 409. Cached response juga dapat berisi state lama; current state diperoleh melalui GET terpisah. Create dan draft replacement menulis audit serta idempotency record tanpa outbox event. Lifecycle command lainnya menulis event dan pending delivery secara atomik bersama state.

## Lease, TLS, dan deduplication

Buka `src/briefflow/delivery/worker.py`:

1. `Worker.claim_next:123–181` memilih satu due job dengan `FOR UPDATE SKIP LOCKED`, menaikkan attempt count, menyimpan claim token serta lease deadline, lalu commit.
2. `Worker.send_claim:183–208` mengirim exact stored bytes melalui HTTP di luar transaction. Default TLS verification memakai configured CA; redirect dan environment proxy dinonaktifkan.
3. `Worker.acknowledge:257–276` hanya menerima hasil jika status masih `in_flight`, token sesuai, dan lease belum kedaluwarsa menurut database clock.
4. `Worker.recover_expired:278–301` mencatat `lease_expired`; attempt yang hilang tetap menghabiskan budget. Default maksimum enam attempt per generation.

Default lease 30 detik tidak membuktikan bahwa HTTP sudah berhenti setelah 30 detik. HTTPX timeout berlaku per phase, bukan total elapsed time. Fencing mencegah stale acknowledgement mengubah row terbaru, tetapi tidak membatalkan effect yang telah diterima downstream.

`src/briefflow/delivery/signing.py`, `sign_headers`, menandatangani timestamp, titik, dan raw body dengan HMAC-SHA256. `src/briefflow/receiver.py:197–222`, `_authenticated_event`, memeriksa signature, freshness lima menit, header, dan event ID dalam payload. Body receiver dibatasi 4,096 bytes.

`receive_event:259–292` menyimpan receipt unik berdasarkan event ID dan menaikkan example effect counter dalam satu transaction. Duplicate dengan bytes sama mendapat success tanpa effect kedua. Authenticated payload berbeda dengan event ID sama mendapat `409 payload_conflict`. Kasus worker mati setelah receiver commit tetapi sebelum acknowledgement dapat mengirim ulang event; receiver deduplication menangani ambiguity tersebut.

`src/briefflow/delivery/admin.py:289–459`, `DeliveryAdmin.replay`, membuat generation baru dari latest dead-letter generation. Event ID dan bytes tetap sama. Coordinator, reason, source/new delivery, version, dan idempotency response dicatat secara atomik. At-least-once transport tidak sama dengan exactly-once transport dan tidak menjamin eventual delivery tanpa batas.

## Latihan perubahan requirement

**Latihan diskusi saja; belum diimplementasikan.** Requirement baru: saat submit, `design_deadline_at` harus lebih awal dari `publication_at`. Nilai yang sama, yang saat ini diterima, harus menghasilkan `422 validation_error`. Partial draft tetap diperbolehkan.

Kandidat diminta menunjukkan perubahan yang diperlukan tanpa menjalankannya selama feature freeze:

- Ubah aturan waktu pada `requests/brief.py`, `validate_submit`, dengan mempertahankan database clock pascalock untuk pemeriksaan `must_be_future`.
- Perbarui `tests/unit/test_brief_contract.py`, terutama `test_submit_allows_deadline_equal_publication_and_future_by_one_microsecond`, karena equality tidak lagi sah. Jangan mempertahankan assertion contract lama.
- Tambahkan atau sesuaikan kasus HTTP pada `tests/integration/test_submit_atomicity.py`: submit yang ditolak tidak boleh mengubah state/version, menambah audit/event/delivery, atau menghabiskan idempotency key.
- Tinjau `tests/integration/test_command_races.py` bila fixture waktunya ikut berubah; locking dan hasil race tidak boleh berubah hanya karena aturan tanggal.

Expected edge cases: equality ditolak; satu microsecond sebelum publication diterima bila masih future; deadline sama dengan database clock tetap ditolak; offset berbeda yang merepresentasikan instant sama tetap ditolak; draft dengan tanggal sama masih dapat disimpan; submit gagal dapat diulang dengan key yang sama setelah draft diperbaiki. Tidak perlu mengubah worker atau receiver karena aturan ini berada pada submit command, bukan delivery policy.

Sebelum implementasi nyata, sepakati field error code untuk equality dan dampak terhadap draft yang sudah tersimpan. Migration lama tidak boleh diedit untuk mengubah database yang sudah berjalan. Latihan ini belum menjadi bukti kemampuan kandidat sampai kandidat menjelaskan trade-off dan mengerjakan perubahan yang disepakati.

## Pertanyaan untuk sesi manusia

1. Bagian mana yang dirancang, ditulis, atau diperbaiki sendiri, dan bantuan apa yang digunakan? Jawaban memerlukan keterangan kandidat, bukan inferensi dari repository.
2. Bagaimana kandidat menjelaskan perbedaan lost response setelah business commit dan lost acknowledgement setelah receiver commit?
3. Mengapa authorization diperiksa sebelum cached idempotency response, dan apa yang terjadi setelah reassignment?
4. Untuk latihan requirement, field error code dan perlakuan terhadap draft lama seperti apa yang akan disepakati dengan pemilik produk?
5. Klaim pengalaman atau dampak apa yang benar-benar dapat didukung? Local verification tidak membuktikan organizational adoption, production use, human PKCE sign-in, atau hosted CI.
