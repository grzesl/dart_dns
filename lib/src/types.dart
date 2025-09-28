import 'dart:ffi';
import 'dart:typed_data';

const int QR_MASK = 0x8000;
const int OPCODE_MASK = 0x7800;
const int AA_MASK = 0x0400;
const int TC_MASK = 0x0200;
const int RD_MASK = 0x0100;
const int RA_MASK = 0x0080;
const int RCODE_MASK = 0x000F;

enum DnsResponse {
  ok(0),
  formatError(1),
  serverFailure(2),
  nameError(3),
  notImplemented(4),
  refused(5);

  const DnsResponse(this.value);
  final int value;

  static DnsResponse getByValue(int i) {
    return DnsResponse.values.firstWhere((x) => x.value == i);
  }
}

enum DnsRecordType {
  A(1),
  NS(2),
  CNAME(5),
  SOA(6),
  PTR(12),
  MX(15),
  TXT(16),
  AAAA(28),
  SRV(33);

  const DnsRecordType(this.value);
  final int value;

  static DnsRecordType getByValue(int i) {
    return DnsRecordType.values.firstWhere((x) => x.value == i);
  }
}

enum DnsOperation {
  QUERY(0),
  IQUERY(1),
  STATUS(2),
  NOTIFY(4),
  UPDATE(5);

  const DnsOperation(this.value);
  final int value;

  static DnsOperation getByValue(int i) {
    return DnsOperation.values.firstWhere((x) => x.value == i);
  }
}

enum ResponseCode {
  NoError(0),
  FormatError(1),
  ServerFailure(2),
  NameError(3);

  const ResponseCode(this.value);
  final int value;

  static ResponseCode getByValue(int i) {
    return ResponseCode.values.firstWhere((x) => x.value == i);
  }
}

enum Query {
  IXFR(251),
  AXFR(252),
  MAILB(253),
  MAILA(254),
  STAR(255);

  const Query(this.value);
  final int value;

  static Query getByValue(int i) {
    return Query.values.firstWhere((x) => x.value == i);
  }
}

class Question {
  final String name;
  final Uint8List orygName;
  final int type;
  final int classType;

  Question(this.name, this.type, this.classType, this.orygName);
}

class ResourceRecord {
  final String name;
  final Uint8List orygName;
  final int type;
  final int classType;
  final int ttl;
  int rd_length = 0;
  final ByteBuffer data;

  ResourceRecord(
    this.name,
    this.type,
    this.classType,
    this.ttl,
    this.rd_length,
    this.data,
    this.orygName,
  );
}

class Message {
  final int id;

  int qr = 1; /* Query/Response Flag */
  final int opcode; /* Operation Code */
  int aa = 1; /* Authoritative Answer Flag */
  final int tc; /* Truncation Flag */
  final int rd; /* Recursion Desired */
  int ra = 0; /* Recursion Available */
  int rcode = 0; /* Response Code */

  final int qdCount; /* Question Count */
  int anCount = 0; /* Answer Record Count */
  int nsCount = 0; /* Authority Record Count */
  int arCount = 0; /* Additional Record Count */

  /* At least one question; questions are copied to the response 1:1 */
  List<Question> questions = [];

  /*
  * Resource records to be send back.
  * Every resource record can be in any of the following places.
  * But every place has a different semantic.
  */
  List<ResourceRecord> answers = [];
  List<ResourceRecord> authorities = [];
  List<ResourceRecord> additionals = [];

  Message(
    this.id,
    this.qr,
    this.opcode,
    this.aa,
    this.tc,
    this.rd,
    this.ra,
    this.rcode,
    this.qdCount,
    this.anCount,
    this.nsCount,
    this.arCount,
  );
}
