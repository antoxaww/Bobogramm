import 'dart:convert';
import 'dart:ui';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:cryptography/cryptography.dart';

void main() {
  runApp(const BoboGram());
}

class BoboGram extends StatelessWidget {
  const BoboGram({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'BOBOGRAM',
      theme: ThemeData(
        brightness: Brightness.dark,
        useMaterial3: true,
        scaffoldBackgroundColor: const Color(0xFF090D14),
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF64B5FF),
          brightness: Brightness.dark,
        ),
        inputDecorationTheme: InputDecorationTheme(
          filled: true,
          fillColor: const Color(0xFF121C29),
          border: OutlineInputBorder(
            borderRadius: BorderRadius.circular(18),
            borderSide: BorderSide.none,
          ),
        ),
      ),
      home: const BoboHome(),
    );
  }
}

class BoboCrypt {
  static final algorithm = AesGcm.with256bits();
  static const prefix = 'BOBOCRYPT:1:';

  static Future<String> generateKey() async {
    final key = await algorithm.newSecretKey();
    final bytes = await key.extractBytes();
    return base64Encode(bytes);
  }

  static SecretKey readKey(String value) {
    final bytes = base64Decode(value.trim());
    if (bytes.length != 32) {
      throw const FormatException('Неверная длина ключа');
    }
    return SecretKey(bytes);
  }

  static Future<String> encrypt(String message, String keyValue) async {
    final key = readKey(keyValue);
    final nonce = algorithm.newNonce();
    final box = await algorithm.encrypt(
      utf8.encode(message),
      secretKey: key,
      nonce: nonce,
      aad: utf8.encode(prefix),
    );
    return prefix + base64Encode(box.concatenation());
  }

  static Future<String> decrypt(String message, String keyValue) async {
    final text = message.trim();
    if (!text.startsWith(prefix)) {
      throw const FormatException('Неизвестный формат');
    }
    final key = readKey(keyValue);
    final bytes = base64Decode(text.substring(prefix.length));
    if (bytes.length < 28) {
      throw const FormatException('Повреждённое сообщение');
    }
    final box = SecretBox.fromConcatenation(
      bytes,
      nonceLength: 12,
      macLength: 16,
    );
    final clearText = await algorithm.decrypt(
      box,
      secretKey: key,
      aad: utf8.encode(prefix),
    );
    return utf8.decode(clearText);
  }
}

class BoboHome extends StatefulWidget {
  const BoboHome({super.key});

  @override
  State<BoboHome> createState() => _BoboHomeState();
}

class _BoboHomeState extends State<BoboHome> {
  final message = TextEditingController();
  final secret = TextEditingController();
  final result = TextEditingController();

  bool hideKey = true;
  bool busy = false;

  static const blue = Color(0xFF64B5FF);
  static const green = Color(0xFF37E6A5);

  void notify(String text) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(text)),
    );
  }

  Future<void> generate() async {
    if (secret.text.isNotEmpty) {
      notify('Сначала сохраните старый ключ и очистите поле');
      return;
    }
    final key = await BoboCrypt.generateKey();
    if (!mounted) return;
    secret.text = key;
    notify('Новый ключ создан');
  }

  Future<void> process(bool encrypting) async {
    if (message.text.isEmpty || secret.text.isEmpty) {
      notify('Введите сообщение и ключ');
      return;
    }
    setState(() => busy = true);
    result.clear();
    try {
      final output = encrypting
          ? await BoboCrypt.encrypt(message.text, secret.text)
          : await BoboCrypt.decrypt(message.text, secret.text);
      if (!mounted) return;
      result.text = output;
      notify(encrypting ? 'Сообщение зашифровано' : 'Сообщение расшифровано');
    } catch (_) {
      if (mounted) {
        notify('Неверный ключ или повреждённое сообщение');
      }
    } finally {
      if (mounted) {
        setState(() => busy = false);
      }
    }
  }

  @override
  void dispose() {
    message.dispose();
    secret.dispose();
    result.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        backgroundColor: const Color(0xFF090D14),
        title: const Row(
          children: [
            Text('🐥'),
            SizedBox(width: 12),
            Text(
              'BOBOGRAM',
              style: TextStyle(
                fontWeight: FontWeight.bold,
                letterSpacing: 2,
                color: blue,
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Очистить сообщения',
            icon: const Icon(Icons.delete_outline),
            onPressed: busy
                ? null
                : () {
                    message.clear();
                    result.clear();
                  },
          ),
        ],
      ),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 800),
          child: ListView(
            padding: const EdgeInsets.all(20),
            children: [
              Container(
                padding: const EdgeInsets.all(24),
                decoration: BoxDecoration(
                  gradient: const LinearGradient(
                    colors: [Color(0xFF163C60), Color(0xFF102337)],
                  ),
                  borderRadius: BorderRadius.circular(26),
                ),
                child: const Column(
                  children: [
                    Icon(Icons.shield_rounded, size: 64, color: green),
                    SizedBox(height: 12),
                    Text(
                      'BOBOCRYPT',
                      style: TextStyle(
                        fontSize: 26,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    SizedBox(height: 8),
                    Text(
                      'Локальное шифрование AES-256-GCM',
                      textAlign: TextAlign.center,
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 24),
              TextField(
                controller: secret,
                obscureText: hideKey,
                autocorrect: false,
                enableSuggestions: false,
                decoration: InputDecoration(
                  labelText: 'Секретный ключ',
                  prefixIcon: const Icon(Icons.key),
                  suffixIcon: IconButton(
                    onPressed: () {
                      setState(() => hideKey = !hideKey);
                    },
                    icon: Icon(
                      hideKey ? Icons.visibility_off : Icons.visibility,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              OutlinedButton.icon(
                onPressed: busy ? null : generate,
                icon: const Icon(Icons.auto_awesome),
                label: const Text('Создать секретный ключ'),
              ),
              const SizedBox(height: 22),
              TextField(
                controller: message,
                minLines: 4,
                maxLines: 10,
                decoration: const InputDecoration(
                  labelText: 'Сообщение',
                  hintText: 'Введите текст или шифротекст',
                ),
              ),
              const SizedBox(height: 16),
              Wrap(
                spacing: 12,
                runSpacing: 12,
                children: [
                  FilledButton.icon(
                    onPressed: busy ? null : () => process(true),
                    icon: const Icon(Icons.lock),
                    label: const Text('Зашифровать'),
                  ),
                  FilledButton.tonalIcon(
                    onPressed: busy ? null : () => process(false),
                    icon: const Icon(Icons.lock_open),
                    label: const Text('Расшифровать'),
                  ),
                ],
              ),
              const SizedBox(height: 20),
              if (busy) const LinearProgressIndicator(),
              TextField(
                controller: result,
                readOnly: true,
                minLines: 4,
                maxLines: 12,
                decoration: const InputDecoration(
                  labelText: 'Результат',
                ),
              ),
              const SizedBox(height: 12),
              OutlinedButton.icon(
                onPressed: () async {
                  if (result.text.isEmpty) return;
                  await Clipboard.setData(ClipboardData(text: result.text));
                  if (mounted) notify('Скопировано');
                },
                icon: const Icon(Icons.copy),
                label: const Text('Копировать результат'),
              ),
              const SizedBox(height: 24),
              const Text(
                'Ключ не сохраняется автоматически. Не отправляйте его вместе с сообщением. Передавайте ключ через независимый защищённый канал.',
                style: TextStyle(color: Colors.white54),
              ),
              const SizedBox(height: 28),
              const Center(
                child: Text(
                  '🐥 BOBOGRAM 0.1 ALPHA',
                  style: TextStyle(
                    color: Colors.white38,
                    letterSpacing: 2,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
