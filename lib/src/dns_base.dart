import 'dart:typed_data';

import 'package:dart_dns/src/types.dart';
import 'package:udp/udp.dart';

class Awesome {
  bool get isAwesome => true;
}

class DNSServer {
  void serve(int port) async {
    var receiver = await UDP.bind(Endpoint.any(port: Port(port)));
    var sender = await UDP.bind(Endpoint.any(port: Port(port)));

    receiver.asStream().listen((datagram) {
      DnsBase dns = DnsBase();

      Message m = dns.decodeMessage(datagram!.data);

      dns.resolveQuery(m);

      Uint8List d = dns.encodeMessage(m);
      //receiver.send(d, Endpoint.loopback());

      sender.send(
        d,
        Endpoint.unicast(datagram.address, port: Port(datagram.port)),
      );
    });

    Future.delayed(Duration(seconds: 105), () => receiver.close());
  }
}

class DnsBase {
  void resolveQuery(Message m) {
    m.qr = 1; // this is a response
    m.aa = 1; // this server is authoritative
    m.ra = 0; // no recursion available
    m.rcode = DnsResponse.ok.value;
    m.anCount = 0;
    m.nsCount = 0;
    m.arCount = 0;

    for (Question q in m.questions) {
      int rlen = 0;
      switch (DnsRecordType.getByValue(q.type)) {
        case DnsRecordType.A:
          rlen = 4;
          ByteData data = ByteData(4);
          data.setInt8(0, 192);
          data.setInt8(1, 168);
          data.setInt8(2, 1);
          data.setInt8(3, 1);
          ResourceRecord r = ResourceRecord(
            q.name,
            q.type,
            q.classType,
            3600,
            rlen,
            data.buffer,
            q.orygName,
          );
          m.answers.add(r);
          break;
        case DnsRecordType.TXT:
          rlen = 5;
          ByteData data = ByteData(5);
          data.setInt8(0, 4);
          data.setInt8(1, 'T'.codeUnits[0]);
          data.setInt8(2, 'E'.codeUnits[0]);
          data.setInt8(3, 'S'.codeUnits[0]);
          data.setInt8(4, 'T'.codeUnits[0]);
          ResourceRecord r = ResourceRecord(
            q.name,
            q.type,
            q.classType,
            3600,
            rlen,
            data.buffer,
            q.orygName,
          );
          m.answers.add(r);
          break;
        default:
          m.rcode = DnsResponse.notImplemented.value;
          break;
      }

      m.anCount++;
    }
  }

  Uint8List decodeDomainName2(Uint8List name, int offset) {
    ByteData buff = ByteData(128);
    int o = 0;
    for (int i = offset; i < name.length; i++) {
      int c = name[i];
      int len = c;

      buff.setInt8(o, len);
      o++;

      if (len == 0) {
        break;
      }

      i++;

      for (int j = 0; j < len; j++) {
        c = name[i];

        buff.setInt8(o, c);
        o++;
        i++;
      }

      i--;
    }

    return buff.buffer.asUint8List().sublist(0, o);
  }

  String decodeDomainName(Uint8List name, int offset) {
    StringBuffer buff = StringBuffer();
    for (int i = offset; i < name.length; i++) {
      int c = name[i];
      int len = c;

      if (len == 0) break;

      i++;

      for (int j = 0; j < len; j++) {
        c = name[i];
        buff.writeCharCode(c);
        i++;
      }

      len = name[i];

      i--;

      if (len != 0) {
        buff.write(".");
      } else {
        break;
      }
    }

    return buff.toString();
  }

  Message decodeMessage(Uint8List data) {
    ByteBuffer b = data.buffer;

    int id = b.asByteData(0, 2).getInt16(0);
    int fields = b.asByteData(2, 2).getInt16(0);

    Message message = Message(
      id,
      (fields & QR_MASK) >> 15,
      (fields & OPCODE_MASK) >> 11,
      (fields & AA_MASK) >> 10,
      (fields & TC_MASK) >> 9,
      (fields & RD_MASK) >> 8,
      (fields & RA_MASK) >> 7,
      (fields & RCODE_MASK),

      b.asByteData(4, 2).getInt16(0),
      b.asByteData(6, 2).getInt16(0),
      b.asByteData(8, 2).getInt16(0),
      b.asByteData(10, 2).getInt16(0),
    );

    int count = message.qdCount;

    for (int i = 0; i < count; i++) {
      String domainName = decodeDomainName(
        b.asByteData().buffer.asUint8List(),
        12,
      );
      Uint8List list = decodeDomainName2(
        b.asByteData().buffer.asUint8List(),
        12,
      );
      Question q = Question(
        domainName,
        b.asByteData(b.lengthInBytes - 4, 2).getUint16(0),
        b.asByteData(b.lengthInBytes - 2, 2).getUint16(0),
        list,
      );
      message.questions.add(q);
    }

    return message;
  }

  int encodeResourceRecord(
    ByteData buffer,
    List<ResourceRecord> records,
    int offset,
  ) {
    for (ResourceRecord r in records) {
      //offset = encodeDomainName(buffer, r.name, offset);

      for (int c in r.orygName) {
        buffer.setInt8(offset, c);
        offset++;
      }

      buffer.setUint16(offset, r.type);
      offset += 2;
      buffer.setUint16(offset, r.classType);
      offset += 2;
      buffer.setInt32(offset, r.ttl);
      offset += 4;
      buffer.setUint16(offset, r.rd_length);
      offset += 2;

      switch (DnsRecordType.getByValue(r.type)) {
        case DnsRecordType.A:
          List<int> addr = r.data.asUint8List();
          for (int c in addr) {
            buffer.setUint8(offset, c);
            offset += 1;
          }
          break;

        case DnsRecordType.TXT:
          List<int> txt = r.data.asInt8List();
          for (int c in txt) {
            buffer.setUint8(offset, c);
            offset += 1;
          }
          break;

        default:
          break;
      }
    }

    return offset;
  }

  int encodeDomainName(ByteData buffer, String name, int offset) {
    for (int c in name.codeUnits) {
      buffer.setInt8(offset, c);
      offset += 1;
    }
    return offset;
  }

  Uint8List encodeMessage(Message message) {
    ByteData buffer = ByteData(256);

    //header

    int offset = 0;
    buffer.setUint16(offset, message.id);

    int fields = 0;
    fields |= ((message.qr << 15) & QR_MASK);
    fields |= ((message.rcode) & RCODE_MASK);

    offset += 2;
    buffer.setUint16(offset, fields);

    offset += 2;
    buffer.setUint16(offset, message.qdCount);

    offset += 2;
    buffer.setUint16(offset, message.anCount);

    offset += 2;
    buffer.setUint16(offset, message.nsCount);

    offset += 2;
    buffer.setUint16(offset, message.arCount);

    offset += 2;
    for (Question q in message.questions) {
      // offset = encodeDomainName(buffer, q.name, offset);

      for (int c in q.orygName) {
        buffer.setInt8(offset, c);
        offset++;
      }

      buffer.setUint16(offset, q.type);
      offset += 2;
      buffer.setUint16(offset, q.classType);
      offset += 2;
    }

    offset = encodeResourceRecord(buffer, message.answers, offset);
    offset = encodeResourceRecord(buffer, message.authorities, offset);
    offset = encodeResourceRecord(buffer, message.additionals, offset);
    return buffer.buffer.asUint8List().sublist(0, offset);
  }
}
