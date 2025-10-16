/*
 * DNS program
 * Johnathan Green (jag7632@rit.edu)
 */

using System.Text.RegularExpressions;
using System;
using System.IO;
using System.Net.Sockets;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;

class Program
{
    string hostname = "";
    string type = "A";
    string dnsServer = "default";

    static void Main(string[] args)
    {
        string hostname = "";
        string type = "A";
        string dnsServer = "default";
        switch (args.Length)
        {
            case 1:
                hostname = args[0];
                break;
            case 2:
                hostname = args[1];
                type = args[0];
                break;
            case 3:
                hostname = args[2];
                type = args[1];
                dnsServer = args[0];
                break;
            default:
                Console.WriteLine("Usage:  <DNSServer> type hostname");
                //hostname = "google.com";
                return;
        }
        if (dnsServer == "default")
        {
            dnsServer = GetDNSServer();
        }
        if (dnsServer == null)
        {
            Console.WriteLine("No DNS Server found");
            return;
        }


        byte[] query = buildQuery(hostname, type);
        IPEndPoint remoteEP = new IPEndPoint(IPAddress.Parse(dnsServer), 53);
        UdpClient client = new UdpClient();
        client.Connect(remoteEP);
        client.Send(query, query.Length);
        byte[] response = client.Receive(ref remoteEP);
        ParseDnsResponse(response, query, type);
        Console.WriteLine($"\nSERVER: {dnsServer}");
        Console.WriteLine($"WHEN: {DateTime.Now}");







    }
    /*
        Gets the DNS server IP address.
        Iterates through all network interfaces to find the first one with a DNS server IP address.
        returns: The DNS server IP address as a string, or null if not found
    */
    static string GetDNSServer()
    {
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback && adapter.OperationalStatus == OperationalStatus.Up)
            {
                foreach (var address in adapter.GetIPProperties().DnsAddresses)
                {
                    if (address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        return address.ToString();
                    }
                }
            }
        }
        return null;
    }
    /*
        Builds a DNS query packet.
        Creates a MemoryStream and BinaryWriter to construct the query packet.
        param hostname: The hostname to query
        param type: The type of DNS query (e.g. A, AAAA)
        returns: The constructed query packet as a byte array
    */   
    static byte[] buildQuery(string hostname, string type)
    {
        MemoryStream stream = new MemoryStream();
        BinaryWriter writer = new BinaryWriter(stream);

        ushort id = (ushort)new Random().Next(0, ushort.MaxValue);
        //writer.Write(id);
        writer.Write((ushort)IPAddress.HostToNetworkOrder((short)id)); // Transaction ID
        writer.Write((ushort)IPAddress.HostToNetworkOrder((short)0x0100)); // Flags: standard query
        writer.Write((ushort)IPAddress.HostToNetworkOrder((short)1)); // Questions
        writer.Write((ushort)0); // Answer RRs
        writer.Write((ushort)0); // Authority RRs
        writer.Write((ushort)0); // Additional RRs

        string[] labels = hostname.Split('.');
        foreach (string label in labels)
        {

            writer.Write((byte)label.Length);
            writer.Write(Encoding.ASCII.GetBytes(label));
        }
        writer.Write((byte)0); // Null label
        if (type == "AAAA")
        {
            writer.Write((ushort)IPAddress.HostToNetworkOrder((short)28)); // Type
        }
        else
        {
            writer.Write((ushort)IPAddress.HostToNetworkOrder((short)1)); // Type
        }
        writer.Write((ushort)IPAddress.HostToNetworkOrder((short)1)); // Class

        return stream.ToArray();
    }
    
    /*
         Parses a DNS response packet.
        Reads the response packet using a BinaryReader and extracts the answer section.
        param data: The DNS response packet as a byte array
        param request: The original DNS query packet as a byte array
        param qtype: The type of DNS query (e.g. A, AAAA)
    */
    static void ParseDnsResponse(byte[] data, byte[] request, string qtype)
    {
        BinaryReader reader = new BinaryReader(new MemoryStream(data));

        reader.ReadUInt16(); // ID
        ushort flags = (ushort)IPAddress.NetworkToHostOrder((short)reader.ReadUInt16());
        ushort qdcount = (ushort)IPAddress.NetworkToHostOrder((short)reader.ReadUInt16());
        ushort ancount = (ushort)IPAddress.NetworkToHostOrder((short)reader.ReadUInt16());
        reader.ReadUInt16(); // NSCOUNT
        reader.ReadUInt16(); // ARCOUNT

        // Skip the question section
        for (int i = 0; i < qdcount; i++)
        {
            SkipName(reader, data);
            reader.ReadUInt16(); // QTYPE
            reader.ReadUInt16(); // QCLASS
        }

        Console.WriteLine("\n;; ANSWER SECTION:");

        for (int i = 0; i < ancount; i++)
        {
            string name = ReadName(reader, data);
            ushort type = (ushort)IPAddress.NetworkToHostOrder((short)reader.ReadUInt16());
            ushort clasz = (ushort)IPAddress.NetworkToHostOrder((short)reader.ReadUInt16());
            uint ttl = (uint)IPAddress.NetworkToHostOrder((int)reader.ReadUInt32());
            ushort rdlength = (ushort)IPAddress.NetworkToHostOrder((short)reader.ReadUInt16());

            string output = $"{name} {ttl} IN ";

            if (type == 1) // A
            {
                byte[] addr = reader.ReadBytes(4);
                output += $"A {new IPAddress(addr)}";
            }
            else if (type == 28) // AAAA
            {
                byte[] addr = reader.ReadBytes(16);
                output += $"AAAA {new IPAddress(addr)}";
            }
            else if (type == 5) // CNAME
            {
                string cname = ReadName(reader, data);
                output += $"CNAME {cname}";
            }
            else
            {
                reader.ReadBytes(rdlength); // skip unknown type
                continue;
            }

            Console.WriteLine(output);
        }
    }

    /*
        Reads a domain name from a DNS packet.
        Follows the domain name compression algorithm to read the name.
        param reader: A BinaryReader to read the packet
        param data: The DNS packet as a byte array
        returns: The domain name as a string
    */
    static string ReadName(BinaryReader reader, byte[] data)
    {
        StringBuilder name = new StringBuilder();
        int position = (int)reader.BaseStream.Position;
        int jumped = -1;
        while (true)
        {
            byte length = data[position];
            if ((length & 0xC0) == 0xC0)
            {
                int offset = ((length & 0x3F) << 8) | data[position + 1];
                if (jumped == -1)
                    reader.BaseStream.Position += 2;
                position = offset;
                if (jumped == -1)
                    jumped = position;
            }
            else if (length == 0)
            {
                if (jumped == -1)
                    reader.BaseStream.Position++;
                break;
            }
            else
            {
                position++;
                if (name.Length > 0)
                    name.Append('.');
                name.Append(Encoding.ASCII.GetString(data, position, length));
                position += length;
                if (jumped == -1)
                    reader.BaseStream.Position = position;
            }
        }
        return name.ToString();
    }

    /*
        Skips a domain name in a DNS packet.
        Follows the domain name compression algorithm to skip the name.
        param reader: A BinaryReader to read the packet
        param data: The DNS packet as a byte array
    */
    static void SkipName(BinaryReader reader, byte[] data)
    {
        byte len;
        while ((len = reader.ReadByte()) != 0)
        {
            if ((len & 0xC0) == 0xC0)
            {
                reader.ReadByte(); // pointer
                break;
            }
            else
            {
                reader.ReadBytes(len);
            }
        }
    }


}