/* Linux native journal digest over exact stdin bytes. */
#include <openssl/evp.h>
#include <stdio.h>
#include <stdint.h>
int main(void) {
 EVP_MD_CTX *state=EVP_MD_CTX_new(); unsigned char buf[4096],value[48]; size_t length,total=0; unsigned int size=0; int rc=1;
 if(!state||EVP_DigestInit_ex(state,EVP_sha384(),NULL)!=1) goto finish;
 while((length=fread(buf,1,sizeof(buf),stdin))!=0){
  total+=length; if(total>1048576||EVP_DigestUpdate(state,buf,length)!=1) goto finish;
 }
 if(total==0||ferror(stdin)||EVP_DigestFinal_ex(state,value,&size)!=1||size!=48)goto finish;
 for(unsigned int i=0;i<size;i++)printf("%02x",value[i]);putchar('\n');rc=0;
 finish: EVP_MD_CTX_free(state);return rc;
}
