// SPDX-License-Identifier: AGPL-3.0-only
// a smoke test of the ktk c abi from dart: the abi version, then one round trip through the door (a door
// key, a join request, the request sealed to the door and opened by the keeper).
// dart run bin/smoke.dart <path to libkryfo_ktk.so>

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

typedef _CallC = Int32 Function(Pointer<Uint8>, Size, Pointer<Pointer<Uint8>>, Pointer<Size>);
typedef _Call = int Function(Pointer<Uint8>, int, Pointer<Pointer<Uint8>>, Pointer<Size>);
typedef _FreeC = Void Function(Pointer<Uint8>, Size);
typedef _Free = void Function(Pointer<Uint8>, int);
typedef _AbiC = Uint32 Function();
typedef _Abi = int Function();

const kAbi = 4;

class Ktk {
  Ktk(String path) : _lib = DynamicLibrary.open(path) {
    _free = _lib.lookupFunction<_FreeC, _Free>('ktk_free');
  }

  final DynamicLibrary _lib;
  late final _Free _free;

  int abiVersion() => _lib.lookupFunction<_AbiC, _Abi>('ktk_abi_version')();

  /// one call: the output copied into dart and handed straight back to ktk_free
  Uint8List call(String name, Uint8List input) {
    final f = _lib.lookupFunction<_CallC, _Call>(name);
    final inp = malloc<Uint8>(input.isEmpty ? 1 : input.length);
    final out = malloc<Pointer<Uint8>>();
    final outLen = malloc<Size>();
    try {
      inp.asTypedList(input.length).setAll(0, input);
      final rc = f(inp, input.length, out, outLen);
      if (rc != 0) throw StateError('$name: code $rc');
      final n = outLen.value;
      if (n == 0) return Uint8List(0);
      final copy = Uint8List.fromList(out.value.asTypedList(n));
      _free(out.value, n);
      return copy;
    } finally {
      malloc.free(inp);
      malloc.free(out);
      malloc.free(outLen);
    }
  }
}

/// framed fields: a u32 little endian length, then the bytes
class Frame {
  final _b = BytesBuilder();

  Frame bytes(List<int> v) {
    _b.add((ByteData(4)..setUint32(0, v.length, Endian.little)).buffer.asUint8List());
    _b.add(v);
    return this;
  }

  Frame u32(int v) => bytes((ByteData(4)..setUint32(0, v, Endian.little)).buffer.asUint8List());
  Frame u64(int v) => bytes((ByteData(8)..setUint64(0, v, Endian.little)).buffer.asUint8List());
  Uint8List done() => _b.takeBytes();
}

List<Uint8List> fields(Uint8List b) {
  final out = <Uint8List>[];
  var i = 0;
  final d = ByteData.sublistView(b);
  while (i < b.length) {
    final n = d.getUint32(i, Endian.little);
    out.add(Uint8List.sublistView(b, i + 4, i + 4 + n));
    i += 4 + n;
  }
  return out;
}

bool same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

void check(bool ok, String what) {
  if (!ok) {
    stderr.writeln('fail: $what');
    exit(1);
  }
  stdout.writeln('ok: $what');
}

void main(List<String> args) {
  final k = Ktk(args.single);
  check(k.abiVersion() == kAbi, 'abi version $kAbi');
  final v = fields(k.call('ktk_version', Uint8List(0)));
  check(ByteData.sublistView(v[0]).getUint32(0, Endian.little) == kAbi, 'version call');
  final cid = Uint8List(32)..fillRange(0, 32, 0x31);
  final term = Uint8List(32)..fillRange(0, 32, 0x41);
  final door = fields(k.call('ktk_door_key', (Frame()..bytes(cid)..u32(20000)..bytes(term)).done()));
  check(door[1].length == 1216, 'door key');
  final req = fields(k.call(
      'ktk_join_request',
      (Frame()
            ..bytes(cid)
            ..bytes(List.filled(32, 1))
            ..bytes(List.filled(32, 3))
            ..bytes('Aster'.codeUnits)
            ..bytes(List.filled(16, 5))
            ..u64(1790000000)
            ..bytes('hi'.codeUnits))
          .done()));
  final gate = List<int>.filled(17, 7)..[16] = 12;
  final content = k.call(
      'ktk_door_seal',
      (Frame()
            ..bytes(cid)
            ..bytes(door[1])
            ..u32(20000)
            ..u32(1)
            ..bytes(gate)
            ..bytes(req[0]))
          .done());
  check(content.length == 3584, 'door content');
  final opened = fields(k.call('ktk_door_open', (Frame()..bytes(cid)..bytes(door[0])..bytes(content)).done()));
  check(same(opened[0], req[0]) && same(opened[1], req[1]), 'the keeper opens the request it was sent');
  try {
    k.call('ktk_door_open', (Frame()..bytes(cid)..bytes(Uint8List(32))..bytes(content)).done());
    check(false, 'a wrong door seed is refused');
  } on StateError {
    check(true, 'a wrong door seed is refused');
  }
}
