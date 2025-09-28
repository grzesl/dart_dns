import 'package:dart_dns/dart_dns.dart';

void main() {
  DNSServer srv = DNSServer();
  srv.serve(9000);
}
