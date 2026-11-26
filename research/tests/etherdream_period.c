#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
static uint32_t C[8];
static inline void step(uint32_t *pa,uint32_t *pb,uint32_t m){uint32_t a=*pa,b=*pb;
 for(int j=0;j<8;j+=2){a=(a*C[j])&m;b^=a;b=(b*C[j+1])&m;a^=b;} *pa=a;*pb=b;}
static uint64_t gcd(uint64_t x,uint64_t y){while(y){uint64_t t=x%y;x=y;y=t;}return x;}
int main(){srand(7);
 for(int k=4;k<=12;k++){uint32_t m=(1u<<k)-1;for(int j=0;j<8;j++)C[j]=((rand()<<1)|1)&m;
  uint64_t N=1ull<<(2*k),L=1,maxp=0;unsigned char*v=calloc(N,1);
  for(uint64_t s=0;s<N;s++){if(v[s])continue;uint32_t a=s&m,b=s>>k;uint64_t p=0;
   do{v[((uint64_t)b<<k)|a]=1;step(&a,&b,m);p++;}while((((uint64_t)b<<k)|a)!=s);
   if(p>maxp)maxp=p;L=L/gcd(L,p)*p;}
  int e=0;uint64_t t=L;while(t%2==0){t/=2;e++;}
  printf("k=%2d maxperiod=%llu LCM=%llu = %llu*2^%d\n",k,maxp,L,t,e);free(v);}
 /* full 32-bit: test period divides 3*2^29 and 3*2^30 */
 for(int r=0;r<2;r++){for(int j=0;j<8;j++)C[j]=(((uint32_t)rand()<<17)^((uint32_t)rand()<<1))|1;
  uint32_t a0=rand()*2654435761u,b0=rand()*40503u,a=a0,b=b0;
  for(uint64_t i=1;i<=(3ull<<30);i++){step(&a,&b,0xffffffffu);
   if(a==a0&&b==b0){printf("32-bit sample %d: period=%llu (3*2^29=%llu)\n",r,i,3ull<<29);goto nx;}}
  printf("32-bit sample %d: period > 3*2^30\n",r);nx:;}
}
