// OpenCL C 1.2. Canonical 124-byte Gensye header, u64 little-endian nonce
// at byte 116. SHA-256 digest bytes compare lexicographically to target.
__constant uint K[64] = {
0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U};
uint rr(uint x, uint n) { return (x >> n) | (x << (32U-n)); }
void init(uint s[8]) {
 s[0]=0x6a09e667U; s[1]=0xbb67ae85U; s[2]=0x3c6ef372U; s[3]=0xa54ff53aU;
 s[4]=0x510e527fU; s[5]=0x9b05688cU; s[6]=0x1f83d9abU; s[7]=0x5be0cd19U;
}
void compress(uint s[8], const uchar b[64]) {
 uint w[64];
 for(uint i=0;i<16;i++) w[i]=((uint)b[i*4]<<24)|((uint)b[i*4+1]<<16)|((uint)b[i*4+2]<<8)|b[i*4+3];
 for(uint i=16;i<64;i++) {
  uint x=w[i-15],y=w[i-2];
  w[i]=w[i-16]+(rr(x,7)^rr(x,18)^(x>>3))+w[i-7]+(rr(y,17)^rr(y,19)^(y>>10));
 }
 uint a=s[0],b0=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];
 for(uint i=0;i<64;i++) {
  uint t1=h+(rr(e,6)^rr(e,11)^rr(e,25))+((e&f)^((~e)&g))+K[i]+w[i];
  uint t2=(rr(a,2)^rr(a,13)^rr(a,22))+((a&b0)^(a&c)^(b0&c));
  h=g;g=f;f=e;e=d+t1;d=c;c=b0;b0=a;a=t1+t2;
 }
 s[0]+=a;s[1]+=b0;s[2]+=c;s[3]+=d;s[4]+=e;s[5]+=f;s[6]+=g;s[7]+=h;
}
void hash_header(__global const uchar *header, ulong nonce, uchar digest[32]) {
 uchar padded[192]; for(uint i=0;i<192;i++) padded[i]=0;
 for(uint i=0;i<124;i++) padded[i]=header[i];
 for(uint i=0;i<8;i++) padded[116+i]=(uchar)(nonce>>(i*8));
 padded[124]=0x80; padded[190]=3; padded[191]=0xe0; // 124*8=992
 uint s[8]; init(s);
 compress(s,padded);compress(s,padded+64);compress(s,padded+128);
 uchar second[64];for(uint i=0;i<64;i++)second[i]=0;
 for(uint i=0;i<8;i++)for(uint j=0;j<4;j++)second[i*4+j]=(uchar)(s[i]>>(24-8*j));
 second[32]=0x80;second[62]=1; // 32*8=256
 init(s);compress(s,second);
 for(uint i=0;i<8;i++)for(uint j=0;j<4;j++)digest[i*4+j]=(uchar)(s[i]>>(24-8*j));
}
__kernel void audit_hashes(__global const uchar *header, ulong base, ulong stride, __global uchar *out) {
 size_t i=get_global_id(0); uchar hash[32];hash_header(header,base+(ulong)i*stride,hash);
 for(uint j=0;j<32;j++)out[i*32+j]=hash[j];
}
__kernel void search(__global const uchar *header, __global const uchar *target,
 ulong base, ulong stride, __global uint *out) {
 uint i=(uint)get_global_id(0);uchar hash[32];hash_header(header,base+(ulong)i*stride,hash);
 int valid=1;
 for(uint j=0;j<32;j++){if(hash[j]<target[j])break;if(hash[j]>target[j]){valid=0;break;}}
 if(valid && atomic_cmpxchg((volatile __global uint*)out,0U,1U)==0U)out[1]=i;
}
